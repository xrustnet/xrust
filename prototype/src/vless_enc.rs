//! Xray 25/26 VLESS Encryption (`mlkem768x25519plus`):
//! X25519 / ML-KEM-768 authentication + ephemeral ML-KEM-768+X25519 PFS key exchange,
//! 0-RTT session tickets, `native` / `xorpub` / `random` modes, and configurable padding.

use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime};

/// 0-RTT ticket expiry tracked against both monotonic and wall clocks so
/// system sleep/suspend (which may pause `Instant`) cannot extend a ticket
/// past its wall-clock lifetime.
#[derive(Clone, Copy, Debug)]
struct TicketExpiry {
    monotonic: Instant,
    wall: SystemTime,
}

impl TicketExpiry {
    fn from_now(ttl: Duration) -> Self {
        Self::from_clocks(Instant::now(), SystemTime::now(), ttl)
    }

    fn from_clocks(now_mono: Instant, now_wall: SystemTime, ttl: Duration) -> Self {
        Self {
            monotonic: now_mono + ttl,
            wall: now_wall + ttl,
        }
    }

    fn is_valid(&self, now_mono: Instant, now_wall: SystemTime) -> bool {
        now_mono < self.monotonic && now_wall < self.wall
    }
}

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::cipher::{AES_256, EncryptionContext, StreamingEncryptingKey, UnboundCipherKey};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const MAX_NONCE: [u8; 12] = [255; 12];
const MAX_RECORD_PLAIN: usize = 8192;
const MAX_WRITE_BATCH_PLAIN: usize = 8 * MAX_RECORD_PLAIN;
/// Fits a full 8-record write batch (`8 * (5 + 8192 + 16) = 65,704` B) in one
/// read without splitting record #8 and matches `write_buf`'s 80 KiB pool bucket.
const READ_AHEAD_CAP: usize = 80 * 1024;
/// Sequential AES-256-CTR keystream cache size for small header XORs (`random` mode).
const CTR_KS_CACHE_LEN: usize = 128;

/// Go's `blake3.DeriveKey(out, string(ctx), key)` over a byte context, using
/// `blake3`'s SIMD backend for the material stage.
pub(crate) fn blake3_derive_key_raw(ctx: &[u8], material: &[u8]) -> [u8; 32] {
    use blake3::hazmat::HasherExt;
    let context_key = xcommon::blake3_ctx::context_key(ctx);
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(material);
    *hasher.finalize().as_bytes()
}
use xcommon::vless_enc::{Padding, encode_header};

// ============================================================================
// ML-KEM-768 64-byte FIPS 203 seed expansion via AWS-LC EVP_HPKE_KEY
// ============================================================================

/// Expands a 64-byte FIPS 203 ML-KEM-768 seed `(d || z)` into `(encapsulation_key_1184, decapsulation_key)`.
pub fn mlkem768_from_seed(seed: &[u8; 64]) -> Result<(Vec<u8>, DecapsulationKey)> {
    let mut public_bytes = vec![0u8; 1184];
    let mut secret_bytes = vec![0u8; 2400];
    unsafe {
        let mut key = MaybeUninit::<aws_lc_sys::EVP_HPKE_KEY>::zeroed();
        aws_lc_sys::EVP_HPKE_KEY_zero(key.as_mut_ptr());
        let ok = aws_lc_sys::EVP_HPKE_KEY_init(
            key.as_mut_ptr(),
            aws_lc_sys::EVP_hpke_mlkem768(),
            seed.as_ptr(),
            seed.len(),
        );
        if ok != 1 {
            aws_lc_sys::EVP_HPKE_KEY_cleanup(key.as_mut_ptr());
            bail!("ML-KEM-768 seed expansion failed");
        }
        let key_ref = key.assume_init_ref();
        std::ptr::copy_nonoverlapping(key_ref.public_key, public_bytes.as_mut_ptr(), 1184);
        std::ptr::copy_nonoverlapping(
            key_ref.expanded_private_key,
            secret_bytes.as_mut_ptr(),
            2400,
        );
        aws_lc_sys::EVP_HPKE_KEY_cleanup(key.as_mut_ptr());
    }
    let dk = DecapsulationKey::new(&ML_KEM_768, &secret_bytes)
        .map_err(|_| anyhow!("invalid ML-KEM-768 decapsulation key"))?;
    Ok((public_bytes, dk))
}

/// Generates a random 64-byte ML-KEM-768 seed and its 1184-byte encapsulation key.
pub fn generate_mlkem768_seed() -> Result<([u8; 64], Vec<u8>)> {
    let mut seed = [0u8; 64];
    rand::fill(&mut seed).map_err(|_| anyhow!("CSPRNG failed"))?;
    let (pub_key, _) = mlkem768_from_seed(&seed)?;
    Ok((seed, pub_key))
}

// ============================================================================
// AEAD + AES-256-CTR helpers
// ============================================================================

struct AeadState {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(ctx: &[u8], key_material: &[u8], use_aes: bool) -> Self {
        let derived = blake3_derive_key_raw(ctx, key_material);
        let alg = if use_aes {
            &AES_256_GCM
        } else {
            &CHACHA20_POLY1305
        };
        let unbound = UnboundKey::new(alg, &derived).expect("valid 32-byte AEAD key");
        Self {
            key: LessSafeKey::new(unbound),
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn seal_in_place_separate_tag(
        &mut self,
        explicit_nonce: Option<[u8; 12]>,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 16]> {
        let n = match explicit_nonce {
            Some(n) => n,
            None => self.next_nonce(),
        };
        let tag = self
            .key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), buf)
            .map_err(|_| anyhow!("VLESS encryption seal failed"))?;
        let mut out = [0u8; 16];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    fn open_in_place<'a>(
        &mut self,
        explicit_nonce: Option<[u8; 12]>,
        aad: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a mut [u8]> {
        let n = match explicit_nonce {
            Some(n) => n,
            None => self.next_nonce(),
        };
        self.key
            .open_in_place(Nonce::assume_unique_for_key(n), Aad::from(aad), buf)
            .map_err(|_| anyhow!("VLESS encryption open failed"))
    }
}

struct AesCtr {
    cipher: StreamingEncryptingKey,
    /// Cached keystream bytes generated in 128-byte (8 AES block) bursts for
    /// small `xor_in_place` calls (5-byte record headers in `random` mode).
    ks: [u8; CTR_KS_CACHE_LEN],
    ks_pos: usize,
}

impl AesCtr {
    fn new(key: &[u8], iv: &[u8]) -> Result<Self> {
        ensure!(iv.len() == 16, "AES-CTR IV must be 16 bytes");
        let derived = blake3::derive_key("VLESS", key);
        let unbound = UnboundCipherKey::new(&AES_256, &derived)
            .map_err(|_| anyhow!("invalid AES-256 key"))?;
        let mut iv_arr = [0u8; 16];
        iv_arr.copy_from_slice(iv);
        let cipher =
            StreamingEncryptingKey::less_safe_ctr(unbound, EncryptionContext::Iv128(iv_arr.into()))
                .map_err(|_| anyhow!("AES-256-CTR init failed"))?;
        Ok(Self {
            cipher,
            ks: [0u8; CTR_KS_CACHE_LEN],
            ks_pos: CTR_KS_CACHE_LEN,
        })
    }

    fn refill_ks(&mut self) -> Result<()> {
        static ZEROS: [u8; CTR_KS_CACHE_LEN] = [0u8; CTR_KS_CACHE_LEN];
        let mut out = [0u8; CTR_KS_CACHE_LEN + 16];
        let updated = self
            .cipher
            .less_safe_update(&ZEROS, &mut out)
            .map_err(|_| anyhow!("AES-256-CTR update failed"))?;
        let written = updated.written();
        ensure!(
            written.len() == CTR_KS_CACHE_LEN,
            "AES-256-CTR length mismatch"
        );
        self.ks.copy_from_slice(written);
        self.ks_pos = 0;
        Ok(())
    }

    fn xor_in_place(&mut self, mut data: &mut [u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        // Always consume any cached keystream first so the stream stays
        // bit-exact with AES-256-CTR across mixed small and large calls.
        let cached = CTR_KS_CACHE_LEN - self.ks_pos;
        if cached > 0 {
            let take = cached.min(data.len());
            for (b, &k) in data[..take]
                .iter_mut()
                .zip(&self.ks[self.ks_pos..self.ks_pos + take])
            {
                *b ^= k;
            }
            self.ks_pos += take;
            data = &mut data[take..];
            if data.is_empty() {
                return Ok(());
            }
        }
        if data.len() <= 32 {
            self.refill_ks()?;
            let len = data.len();
            for (b, &k) in data.iter_mut().zip(&self.ks[..len]) {
                *b ^= k;
            }
            self.ks_pos = len;
            return Ok(());
        }
        const CHUNK_SIZE: usize = 1024;
        let mut out = [0u8; CHUNK_SIZE + 16];
        for chunk in data.chunks_mut(CHUNK_SIZE) {
            let updated = self
                .cipher
                .less_safe_update(chunk, &mut out[..chunk.len() + 16])
                .map_err(|_| anyhow!("AES-256-CTR update failed"))?;
            let written = updated.written();
            ensure!(written.len() == chunk.len(), "AES-256-CTR length mismatch");
            chunk.copy_from_slice(written);
        }
        Ok(())
    }
}

fn decode_header(h: &[u8; 5]) -> Result<usize> {
    xcommon::vless_enc::decode_header(h).ok_or_else(|| anyhow!("invalid header: {h:?}"))
}

fn next_u64() -> u64 {
    let mut b = [0u8; 8];
    let _ = rand::fill(&mut b);
    u64::from_le_bytes(b)
}

/// Go's `crypto.RandBetween`: `[from, to)`.
fn rand_between(from: i64, to: i64) -> i64 {
    xcommon::vless_enc::rand_between(from, to, &mut next_u64)
}

fn parse_padding(padding: &str) -> Result<Padding> {
    Ok(xcommon::vless_enc::parse_padding(padding)?)
}

fn create_padding(padding: &Padding) -> (usize, Vec<usize>, Vec<Duration>) {
    let mut buf = [0u8; 64];
    let mut pos = buf.len();
    let mut next_u64 = || -> u64 {
        if pos + 8 > buf.len() {
            let _ = rand::fill(&mut buf);
            pos = 0;
        }
        let val = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
        pos += 8;
        val
    };
    xcommon::vless_enc::create_padding(padding, &mut next_u64)
}

// ============================================================================
// XorState (for `random` / xorMode == 2)
// ============================================================================

struct XorHalf {
    ctr: AesCtr,
    skip: usize,
    header: [u8; 5],
    header_len: usize,
}

impl XorHalf {
    fn new(ctr: AesCtr, skip: usize) -> Self {
        Self {
            ctr,
            skip,
            header: [0u8; 5],
            header_len: 0,
        }
    }

    fn transform_out(&mut self, data: &mut [u8]) -> Result<()> {
        let mut p = data;
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                break;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header_len;
            if p.len() < need {
                self.header[self.header_len..self.header_len + p.len()].copy_from_slice(p);
                self.header_len += p.len();
                self.ctr.xor_in_place(p)?;
                break;
            }
            self.header[self.header_len..5].copy_from_slice(&p[..need]);
            self.skip = decode_header(&self.header).unwrap_or(0);
            self.header_len = 0;
            self.ctr.xor_in_place(&mut p[..need])?;
            p = &mut p[need..];
        }
        Ok(())
    }

    fn transform_in(&mut self, data: &mut [u8]) -> Result<()> {
        let mut p = data;
        loop {
            if p.len() <= self.skip {
                self.skip -= p.len();
                break;
            }
            p = &mut p[self.skip..];
            self.skip = 0;
            let need = 5 - self.header_len;
            if p.len() < need {
                self.ctr.xor_in_place(p)?;
                self.header[self.header_len..self.header_len + p.len()].copy_from_slice(p);
                self.header_len += p.len();
                break;
            }
            self.ctr.xor_in_place(&mut p[..need])?;
            self.header[self.header_len..5].copy_from_slice(&p[..need]);
            self.skip = decode_header(&self.header).unwrap_or(0);
            self.header_len = 0;
            p = &mut p[need..];
        }
        Ok(())
    }
}

// ============================================================================
// ClientInstance & ServerInstance
// ============================================================================

enum ClientRelayKey {
    X25519([u8; 32]),
    MlKem768(EncapsulationKey),
}

struct ClientTicketState {
    expire: Option<TicketExpiry>,
    pfs_key: Vec<u8>,
    ticket: [u8; 16],
}

pub struct ClientInstance {
    keys: Vec<ClientRelayKey>,
    keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds: u32,
    padding: Padding,
    state: RwLock<ClientTicketState>,
}

impl ClientInstance {
    /// Parses a VLESS `encryption` string (`"none"` -> `Ok(None)`, `"mlkem768x25519plus...."` -> `Ok(Some(...))`).
    pub fn parse(spec: &str) -> Result<Option<Arc<Self>>> {
        if spec == "none" {
            return Ok(None);
        }
        ensure!(
            !spec.is_empty(),
            "VLESS users: please set \"encryption\":\"none\" or a valid mlkem768x25519plus config"
        );
        let parts: Vec<&str> = spec.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS encryption: {spec}"
        );
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => bail!("unsupported VLESS encryption mode: {other}"),
        };
        let seconds = match parts[2] {
            "1rtt" => 0,
            "0rtt" => 1,
            other => bail!("unsupported VLESS encryption rtt mode: {other}"),
        };
        let mut padding_parts = Vec::new();
        let mut raw_keys = Vec::new();
        for seg in &parts[3..] {
            if seg.len() < 20 {
                padding_parts.push(*seg);
                continue;
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(seg)
                .with_context(|| format!("invalid base64 key in VLESS encryption"))?;
            ensure!(
                decoded.len() == 32 || decoded.len() == 1184,
                "invalid VLESS encryption key length: {}",
                decoded.len()
            );
            raw_keys.push(decoded);
        }
        ensure!(!raw_keys.is_empty(), "missing keys in VLESS encryption");
        let padding_str = padding_parts.join(".");
        let padding = parse_padding(&padding_str)?;

        let mut keys = Vec::with_capacity(raw_keys.len());
        let mut hash32s = Vec::with_capacity(raw_keys.len());
        let mut relays_length = 0usize;
        for k in &raw_keys {
            if k.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(k);
                keys.push(ClientRelayKey::X25519(arr));
                relays_length += 32 + 32;
            } else {
                // Pre-parse and store encapsulation key once.
                let ek = EncapsulationKey::new(&ML_KEM_768, k)
                    .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;
                keys.push(ClientRelayKey::MlKem768(ek));
                relays_length += 1088 + 32;
            }
            hash32s.push(*blake3::hash(k).as_bytes());
        }
        relays_length -= 32;

        Ok(Some(Arc::new(Self {
            keys,
            keys_bytes: raw_keys,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding,
            state: RwLock::new(ClientTicketState {
                expire: None,
                pfs_key: Vec::new(),
                ticket: [0u8; 16],
            }),
        })))
    }

    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
        self: &Arc<Self>,
        mut conn: S,
    ) -> Result<EncryptedStream<S>> {
        let use_aes = has_aes_hardware();
        let iv_and_relays_len = 16 + self.relays_length;
        let pfs_kex_len = 18 + 1184 + 32 + 16;
        let (padding_len, mut padding_lens, padding_gaps) = create_padding(&self.padding);

        let mut iv = [0u8; 16];
        rand::fill(&mut iv).map_err(|_| anyhow!("CSPRNG failed"))?;

        let mut relays = vec![0u8; self.relays_length];
        let mut nfs_key = Vec::new();
        let mut last_ctr: Option<AesCtr> = None;
        let mut pos = 0usize;

        for (j, key) in self.keys.iter().enumerate() {
            let index = match key {
                ClientRelayKey::X25519(peer_pub) => {
                    let eph = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
                        .map_err(|_| anyhow!("X25519 keygen failed"))?;
                    let pub_bytes = eph
                        .compute_public_key()
                        .map_err(|_| anyhow!("X25519 pubkey failed"))?;
                    relays[pos..pos + 32].copy_from_slice(pub_bytes.as_ref());
                    nfs_key = agreement::agree_ephemeral(
                        eph,
                        &UnparsedPublicKey::new(&X25519, peer_pub),
                        anyhow!("X25519 ECDH failed"),
                        |secret| Ok(secret.to_vec()),
                    )?;
                    32
                }
                ClientRelayKey::MlKem768(ek) => {
                    let (ct, ss) = ek
                        .encapsulate()
                        .map_err(|_| anyhow!("ML-KEM-768 encapsulate failed"))?;
                    relays[pos..pos + 1088].copy_from_slice(ct.as_ref());
                    nfs_key = ss.as_ref().to_vec();
                    1088
                }
            };
            if self.xor_mode > 0 {
                AesCtr::new(&self.keys_bytes[j], &iv)?
                    .xor_in_place(&mut relays[pos..pos + index])?;
            }
            if let Some(ref mut ctr) = last_ctr {
                ctr.xor_in_place(&mut relays[pos..pos + 32])?;
            }
            if j == self.keys.len() - 1 {
                break;
            }
            let mut next_ctr = AesCtr::new(&nfs_key, &iv)?;
            relays[pos + index..pos + index + 32].copy_from_slice(&self.hash32s[j + 1]);
            next_ctr.xor_in_place(&mut relays[pos + index..pos + index + 32])?;
            last_ctr = Some(next_ctr);
            pos += index + 32;
        }

        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        // 0-RTT path if ticket is cached and unexpired.
        if self.seconds > 0 {
            let cached = {
                let st = self.state.read().unwrap();
                let now_mono = Instant::now();
                let now_wall = SystemTime::now();
                if st
                    .expire
                    .is_some_and(|exp| exp.is_valid(now_mono, now_wall))
                {
                    Some((st.pfs_key.clone(), st.ticket))
                } else {
                    None
                }
            };
            if let Some((pfs_key, ticket)) = cached {
                let mut united_key = Vec::with_capacity(pfs_key.len() + nfs_key.len());
                united_key.extend_from_slice(&pfs_key);
                united_key.extend_from_slice(&nfs_key);

                let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                pre_write.extend_from_slice(&iv);
                pre_write.extend_from_slice(&relays);

                let len_start = pre_write.len();
                pre_write.extend_from_slice(&[0u8, 32u8]);
                let len_tag =
                    nfs_aead.seal_in_place_separate_tag(None, &[], &mut pre_write[len_start..])?;
                pre_write.extend_from_slice(&len_tag);

                let ticket_start = pre_write.len();
                pre_write.extend_from_slice(&ticket);
                let ticket_tag = nfs_aead.seal_in_place_separate_tag(
                    None,
                    &[],
                    &mut pre_write[ticket_start..],
                )?;
                pre_write.extend_from_slice(&ticket_tag);

                let aead = AeadState::new(&pre_write[ticket_start..], &united_key, use_aes);
                let out_xor = if self.xor_mode == 2 {
                    Some(XorHalf::new(
                        AesCtr::new(&united_key, &iv)?,
                        pre_write.len(),
                    ))
                } else {
                    None
                };

                return Ok(EncryptedStream {
                    inner: conn,
                    use_aes,
                    united_key,
                    aead,
                    peer_aead: None,
                    peer_padding_len: 0,
                    pre_write: Some(pre_write),
                    client_0rtt: Some(self.clone()),
                    xor_mode: self.xor_mode,
                    out_xor,
                    in_xor: None,
                    write_buf: Vec::new(),
                    write_pos: 0,
                    read_stage: ReadStage::WaitServerRandom,
                    read_buf: Vec::new(),
                    read_raw_start: 0,
                    read_plain_start: 0,
                    read_plain_end: 0,
                    pending_read_err: None,
                    direct_read: Arc::new(AtomicBool::new(false)),
                    direct_write: Arc::new(AtomicBool::new(false)),
                });
            }
        }

        // 1-RTT handshake
        let mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| anyhow!("ML-KEM-768 keygen failed"))?;
        let mlkem_ek_bytes = mlkem_dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .map_err(|_| anyhow!("ML-KEM-768 ek bytes failed"))?;
        let x25519_eph = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
            .map_err(|_| anyhow!("X25519 keygen failed"))?;
        let x25519_pub = x25519_eph
            .compute_public_key()
            .map_err(|_| anyhow!("X25519 pubkey failed"))?;

        let mut pfs_public_key = Vec::with_capacity(1184 + 32);
        pfs_public_key.extend_from_slice(mlkem_ek_bytes.as_ref());
        pfs_public_key.extend_from_slice(x25519_pub.as_ref());

        let mut client_hello = Vec::with_capacity(iv_and_relays_len + pfs_kex_len + padding_len);
        client_hello.extend_from_slice(&iv);
        client_hello.extend_from_slice(&relays);

        let pfs_len_start = client_hello.len();
        client_hello.extend_from_slice(&((pfs_kex_len - 18) as u16).to_be_bytes());
        let tag =
            nfs_aead.seal_in_place_separate_tag(None, &[], &mut client_hello[pfs_len_start..])?;
        client_hello.extend_from_slice(&tag);

        let pfs_pub_start = client_hello.len();
        client_hello.extend_from_slice(&pfs_public_key);
        let tag =
            nfs_aead.seal_in_place_separate_tag(None, &[], &mut client_hello[pfs_pub_start..])?;
        client_hello.extend_from_slice(&tag);

        let pad_len_start = client_hello.len();
        client_hello.extend_from_slice(&((padding_len - 18) as u16).to_be_bytes());
        let tag =
            nfs_aead.seal_in_place_separate_tag(None, &[], &mut client_hello[pad_len_start..])?;
        client_hello.extend_from_slice(&tag);

        let pad_body_start = client_hello.len();
        client_hello.resize(pad_body_start + (padding_len - 18 - 16), 0);
        let tag =
            nfs_aead.seal_in_place_separate_tag(None, &[], &mut client_hello[pad_body_start..])?;
        client_hello.extend_from_slice(&tag);

        padding_lens[0] += iv_and_relays_len + pfs_kex_len;
        let mut offset = 0usize;
        for (idx, l) in padding_lens.iter().enumerate() {
            if *l > 0 {
                conn.write_all(&client_hello[offset..offset + *l]).await?;
                conn.flush().await?;
                offset += *l;
            }
            if let Some(gap) = padding_gaps.get(idx) {
                if !gap.is_zero() {
                    tokio::time::sleep(*gap).await;
                }
            }
        }

        let mut enc_server_pfs = vec![0u8; 1088 + 32 + 16];
        conn.read_exact(&mut enc_server_pfs).await?;
        let server_pfs_plain = nfs_aead.open_in_place(Some(MAX_NONCE), &[], &mut enc_server_pfs)?;
        let mlkem_ss = mlkem_dk
            .decapsulate(Ciphertext::from(&server_pfs_plain[..1088]))
            .map_err(|_| anyhow!("ML-KEM-768 decapsulate failed"))?;
        let x25519_ss = agreement::agree_ephemeral(
            x25519_eph,
            &UnparsedPublicKey::new(&X25519, &server_pfs_plain[1088..1088 + 32]),
            anyhow!("X25519 ECDH failed"),
            |s| Ok(s.to_vec()),
        )?;

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_ref());
        pfs_key.extend_from_slice(&x25519_ss);

        let mut united_key = Vec::with_capacity(64 + nfs_key.len());
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let aead = AeadState::new(&pfs_public_key, &united_key, use_aes);
        let mut peer_aead = AeadState::new(&server_pfs_plain[..1088 + 32], &united_key, use_aes);

        let mut enc_ticket = [0u8; 32];
        conn.read_exact(&mut enc_ticket).await?;
        let ticket_plain = peer_aead.open_in_place(None, &[], &mut enc_ticket)?;
        let mut ticket = [0u8; 16];
        ticket.copy_from_slice(ticket_plain);
        let ticket_seconds = u16::from_be_bytes([ticket[0], ticket[1]]) as u64;

        if self.seconds > 0 && ticket_seconds > 0 {
            let mut st = self.state.write().unwrap();
            st.expire = Some(TicketExpiry::from_now(Duration::from_secs(ticket_seconds)));
            st.pfs_key = pfs_key;
            st.ticket = ticket;
        }

        let mut enc_pad_len = [0u8; 18];
        conn.read_exact(&mut enc_pad_len).await?;
        let pad_len_plain = peer_aead.open_in_place(None, &[], &mut enc_pad_len)?;
        let peer_padding_len = u16::from_be_bytes([pad_len_plain[0], pad_len_plain[1]]) as usize;

        let (out_xor, in_xor) = if self.xor_mode == 2 {
            (
                Some(XorHalf::new(AesCtr::new(&united_key, &iv)?, 0)),
                Some(XorHalf::new(
                    AesCtr::new(&united_key, &ticket)?,
                    peer_padding_len,
                )),
            )
        } else {
            (None, None)
        };

        Ok(EncryptedStream {
            inner: conn,
            use_aes,
            united_key,
            aead,
            peer_aead: Some(peer_aead),
            peer_padding_len,
            pre_write: None,
            client_0rtt: None,
            xor_mode: self.xor_mode,
            out_xor,
            in_xor,
            write_buf: Vec::new(),
            write_pos: 0,
            read_stage: if peer_padding_len > 0 {
                ReadStage::WaitPeerPadding
            } else {
                ReadStage::WaitHeader
            },
            read_buf: Vec::new(),
            read_raw_start: 0,
            read_plain_start: 0,
            read_plain_end: 0,
            pending_read_err: None,
            direct_read: Arc::new(AtomicBool::new(false)),
            direct_write: Arc::new(AtomicBool::new(false)),
        })
    }
}

enum ServerRelayKey {
    X25519(agreement::PrivateKey),
    MlKem768(DecapsulationKey),
}

// Go Xray bounds neither; these only stop unbounded growth, far above real use.
const MAX_SERVER_SESSIONS: usize = 65_536;
const MAX_SEEN_NFS_KEYS_PER_SESSION: usize = 16_384;

/// Go `protocol.HasAESGCMHardwareSupport`: the client picks AES-GCM only with
/// hardware AES, otherwise ChaCha20-Poly1305 (the server accepts both).
fn has_aes_hardware() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        true
    }
}

/// Tell the client its ticket is unusable: noise that never parses as a
/// record header, so it starts a fresh 1-RTT handshake.
async fn send_ticket_noise<S: AsyncWrite + Unpin>(conn: &mut S) {
    let noise_len = rand_between(1279, 2279) as usize;
    let mut noise = vec![0u8; noise_len];
    loop {
        let _ = rand::fill(&mut noise);
        // The 0-RTT client consumes `noise[0..16]` as `server_random` and decodes
        // `noise[16..21]` as the first record header.
        let hdr = [noise[16], noise[17], noise[18], noise[19], noise[20]];
        if decode_header(&hdr).is_err() {
            break;
        }
    }
    let _ = conn.write_all(&noise).await;
    let _ = conn.flush().await;
}

struct ServerSession {
    pfs_key: Vec<u8>,
    expire: TicketExpiry,
    seen_nfs_keys: std::sync::Mutex<std::collections::HashSet<[u8; 32]>>,
    seen_nfs_keys_len: AtomicUsize,
}

impl ServerSession {
    /// A session that can still be resumed. A full one counts as expired, so the
    /// client is told to drop its ticket instead of having the connection cut.
    fn is_resumable(&self, now_mono: Instant, now_wall: SystemTime) -> bool {
        self.expire.is_valid(now_mono, now_wall)
            && self.seen_nfs_keys_len.load(Ordering::Acquire) < MAX_SEEN_NFS_KEYS_PER_SESSION
    }

    fn record_nfs_key(&self, nfs_arr: [u8; 32]) -> Result<()> {
        let mut seen = self.seen_nfs_keys.lock().unwrap();
        ensure!(
            !seen.contains(&nfs_arr),
            "VLESS encryption 0-RTT replay detected"
        );
        ensure!(
            seen.len() < MAX_SEEN_NFS_KEYS_PER_SESSION,
            "VLESS encryption 0-RTT session nfs_key limit exceeded"
        );
        seen.insert(nfs_arr);
        self.seen_nfs_keys_len.store(seen.len(), Ordering::Release);
        Ok(())
    }
}

pub struct ServerInstance {
    keys: Vec<ServerRelayKey>,
    pub_keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: u32,
    seconds_from: i64,
    seconds_to: i64,
    padding: Padding,
    sessions: RwLock<HashMap<[u8; 16], Arc<ServerSession>>>,
}

impl ServerInstance {
    fn store_session(
        &self,
        ticket: [u8; 16],
        pfs_key: Vec<u8>,
        now_mono: Instant,
        now_wall: SystemTime,
        expire: TicketExpiry,
    ) {
        let mut map = self.sessions.write().unwrap();
        if map.len() >= 2048 && map.len() % 1024 == 0 || map.len() >= MAX_SERVER_SESSIONS {
            map.retain(|_, s| s.expire.is_valid(now_mono, now_wall));
        }
        if map.len() >= MAX_SERVER_SESSIONS {
            // Drop the oldest sixteenth at once rather than scanning per handshake.
            let mut expiries: Vec<Instant> = map.values().map(|s| s.expire.monotonic).collect();
            let cut = *expiries.select_nth_unstable(MAX_SERVER_SESSIONS / 16).1;
            map.retain(|_, s| s.expire.monotonic > cut);
        }
        map.insert(
            ticket,
            Arc::new(ServerSession {
                pfs_key,
                expire,
                seen_nfs_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
                seen_nfs_keys_len: AtomicUsize::new(0),
            }),
        );
    }

    /// Parses a VLESS `decryption` string (`"none"` -> `Ok(None)`, `"mlkem768x25519plus...."` -> `Ok(Some(...))`).
    pub fn parse(spec: &str) -> Result<Option<Arc<Self>>> {
        if spec == "none" {
            return Ok(None);
        }
        ensure!(
            !spec.is_empty(),
            "VLESS settings: please set \"decryption\":\"none\" or a valid mlkem768x25519plus config"
        );
        let parts: Vec<&str> = spec.split('.').collect();
        ensure!(
            parts.len() >= 4 && parts[0] == "mlkem768x25519plus",
            "unsupported VLESS decryption: {spec}"
        );
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => bail!("unsupported VLESS decryption mode: {other}"),
        };
        let time_spec = parts[2].strip_suffix('s').unwrap_or(parts[2]);
        let (seconds_from, seconds_to) = if let Some((a, b)) = time_spec.split_once('-') {
            (a.parse::<i64>()?, b.parse::<i64>()?)
        } else {
            (time_spec.parse::<i64>()?, 0)
        };
        let mut padding_parts = Vec::new();
        let mut raw_keys = Vec::new();
        for seg in &parts[3..] {
            if seg.len() < 20 {
                padding_parts.push(*seg);
                continue;
            }
            let decoded = URL_SAFE_NO_PAD
                .decode(seg)
                .with_context(|| "invalid base64 key in VLESS decryption")?;
            ensure!(
                decoded.len() == 32 || decoded.len() == 64,
                "invalid VLESS decryption key length: {}",
                decoded.len()
            );
            raw_keys.push(decoded);
        }
        ensure!(!raw_keys.is_empty(), "missing keys in VLESS decryption");
        let padding_str = padding_parts.join(".");
        let padding = parse_padding(&padding_str)?;

        let mut keys = Vec::with_capacity(raw_keys.len());
        let mut pub_keys_bytes = Vec::with_capacity(raw_keys.len());
        let mut hash32s = Vec::with_capacity(raw_keys.len());
        let mut relays_length = 0usize;

        for k in raw_keys {
            if k.len() == 32 {
                let mut sk_bytes = [0u8; 32];
                sk_bytes.copy_from_slice(&k);
                let priv_key = agreement::PrivateKey::from_private_key(&X25519, &sk_bytes)
                    .map_err(|_| anyhow!("invalid X25519 private key"))?;
                let pub_key = priv_key
                    .compute_public_key()
                    .map_err(|_| anyhow!("X25519 pubkey derivation failed"))?;
                let pub_vec = pub_key.as_ref().to_vec();
                hash32s.push(*blake3::hash(&pub_vec).as_bytes());
                pub_keys_bytes.push(pub_vec);
                keys.push(ServerRelayKey::X25519(priv_key));
                relays_length += 32 + 32;
            } else {
                let mut seed = [0u8; 64];
                seed.copy_from_slice(&k);
                let (pub_vec, dk) = mlkem768_from_seed(&seed)?;
                hash32s.push(*blake3::hash(&pub_vec).as_bytes());
                pub_keys_bytes.push(pub_vec);
                keys.push(ServerRelayKey::MlKem768(dk));
                relays_length += 1088 + 32;
            }
        }
        relays_length -= 32;

        Ok(Some(Arc::new(Self {
            keys,
            pub_keys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
            sessions: RwLock::new(HashMap::new()),
        })))
    }

    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        mut conn: S,
    ) -> Result<EncryptedStream<S>> {
        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        conn.read_exact(&mut iv_and_relays).await?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&iv_and_relays[..16]);
        let relays = &mut iv_and_relays[16..];

        let mut nfs_key = Vec::new();
        let mut last_ctr: Option<AesCtr> = None;
        let mut pos = 0usize;

        for (j, key) in self.keys.iter().enumerate() {
            if let Some(ref mut ctr) = last_ctr {
                ctr.xor_in_place(&mut relays[pos..pos + 32])?;
            }
            let index = match key {
                ServerRelayKey::X25519(_) => 32,
                ServerRelayKey::MlKem768(_) => 1088,
            };
            if self.xor_mode > 0 {
                AesCtr::new(&self.pub_keys_bytes[j], &iv)?
                    .xor_in_place(&mut relays[pos..pos + index])?;
            }
            match key {
                ServerRelayKey::X25519(priv_key) => {
                    ensure!(
                        relays[pos + 31] <= 127,
                        "the highest bit of the last byte of peer X25519 public key is not 0"
                    );
                    nfs_key = agreement::agree(
                        priv_key,
                        &UnparsedPublicKey::new(&X25519, &relays[pos..pos + 32]),
                        anyhow!("X25519 ECDH failed"),
                        |secret| Ok(secret.to_vec()),
                    )?;
                }
                ServerRelayKey::MlKem768(dk) => {
                    let ss = dk
                        .decapsulate(Ciphertext::from(&relays[pos..pos + 1088]))
                        .map_err(|_| anyhow!("ML-KEM-768 decapsulate failed"))?;
                    nfs_key = ss.as_ref().to_vec();
                }
            }
            if j == self.keys.len() - 1 {
                break;
            }
            pos += index;
            let mut next_ctr = AesCtr::new(&nfs_key, &iv)?;
            next_ctr.xor_in_place(&mut relays[pos..pos + 32])?;
            ensure!(
                relays[pos..pos + 32] == self.hash32s[j + 1],
                "unexpected VLESS encryption relay hash32"
            );
            last_ctr = Some(next_ctr);
            pos += 32;
        }

        let mut use_aes = true;
        let mut nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);

        let mut enc_len = [0u8; 18];
        conn.read_exact(&mut enc_len).await?;
        let mut try_buf = enc_len;
        let length = match nfs_aead.open_in_place(None, &[], &mut try_buf) {
            Ok(plain) => u16::from_be_bytes([plain[0], plain[1]]) as usize,
            Err(_) => {
                use_aes = false;
                nfs_aead = AeadState::new(&iv, &nfs_key, use_aes);
                let mut try_buf2 = enc_len;
                let plain = nfs_aead.open_in_place(None, &[], &mut try_buf2)?;
                u16::from_be_bytes([plain[0], plain[1]]) as usize
            }
        };

        // 0-RTT session resumption
        if length == 32 {
            ensure!(
                self.seconds_from > 0 || self.seconds_to > 0,
                "0-RTT is not allowed"
            );
            let mut enc_ticket = [0u8; 32];
            conn.read_exact(&mut enc_ticket).await?;
            let enc_ticket_copy = enc_ticket;
            let ticket_plain = nfs_aead.open_in_place(None, &[], &mut enc_ticket)?;
            let mut ticket = [0u8; 16];
            ticket.copy_from_slice(ticket_plain);

            let session = {
                let now_mono = Instant::now();
                let now_wall = SystemTime::now();
                let map = self.sessions.read().unwrap();
                map.get(&ticket)
                    .filter(|s| s.is_resumable(now_mono, now_wall))
                    .cloned()
            };
            let Some(session) = session else {
                send_ticket_noise(&mut conn).await;
                bail!("expired VLESS encryption ticket");
            };
            {
                let mut nfs_arr = [0u8; 32];
                nfs_arr.copy_from_slice(&nfs_key[..32]);
                if let Err(err) = session.record_nfs_key(nfs_arr) {
                    // Lost the race for the last slot: same as a full session.
                    if err.to_string().contains("limit exceeded") {
                        send_ticket_noise(&mut conn).await;
                    }
                    return Err(err);
                }
            }

            let mut united_key = Vec::with_capacity(session.pfs_key.len() + nfs_key.len());
            united_key.extend_from_slice(&session.pfs_key);
            united_key.extend_from_slice(&nfs_key);

            let mut server_random = [0u8; 16];
            rand::fill(&mut server_random).map_err(|_| anyhow!("CSPRNG failed"))?;
            let aead = AeadState::new(&server_random, &united_key, use_aes);
            let peer_aead = AeadState::new(&enc_ticket_copy, &united_key, use_aes);

            let (out_xor, in_xor) = if self.xor_mode == 2 {
                (
                    Some(XorHalf::new(AesCtr::new(&united_key, &server_random)?, 16)),
                    Some(XorHalf::new(AesCtr::new(&united_key, &iv)?, 0)),
                )
            } else {
                (None, None)
            };

            return Ok(EncryptedStream {
                inner: conn,
                use_aes,
                united_key,
                aead,
                peer_aead: Some(peer_aead),
                peer_padding_len: 0,
                pre_write: Some(server_random.to_vec()),
                client_0rtt: None,
                xor_mode: self.xor_mode,
                out_xor,
                in_xor,
                write_buf: Vec::new(),
                write_pos: 0,
                read_stage: ReadStage::WaitHeader,
                read_buf: Vec::new(),
                read_raw_start: 0,
                read_plain_start: 0,
                read_plain_end: 0,
                pending_read_err: None,
                direct_read: Arc::new(AtomicBool::new(false)),
                direct_write: Arc::new(AtomicBool::new(false)),
            });
        }

        // 1-RTT handshake
        ensure!(
            length >= 1184 + 32 + 16,
            "VLESS encryption PFS key too short"
        );
        let mut enc_client_pfs = vec![0u8; length];
        conn.read_exact(&mut enc_client_pfs).await?;
        let client_pfs_plain = nfs_aead.open_in_place(None, &[], &mut enc_client_pfs)?;

        let mlkem_ek = EncapsulationKey::new(&ML_KEM_768, &client_pfs_plain[..1184])
            .map_err(|_| anyhow!("invalid client ML-KEM-768 key"))?;
        let (mlkem_ct, mlkem_ss) = mlkem_ek
            .encapsulate()
            .map_err(|_| anyhow!("ML-KEM-768 encapsulate failed"))?;

        let x25519_eph = EphemeralPrivateKey::generate(&X25519, &rand::SystemRandom::new())
            .map_err(|_| anyhow!("X25519 keygen failed"))?;
        let x25519_pub = x25519_eph
            .compute_public_key()
            .map_err(|_| anyhow!("X25519 pubkey failed"))?;
        let x25519_ss = agreement::agree_ephemeral(
            x25519_eph,
            &UnparsedPublicKey::new(&X25519, &client_pfs_plain[1184..1184 + 32]),
            anyhow!("X25519 ECDH failed"),
            |s| Ok(s.to_vec()),
        )?;

        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(mlkem_ss.as_ref());
        pfs_key.extend_from_slice(&x25519_ss);

        let mut united_key = Vec::with_capacity(64 + nfs_key.len());
        united_key.extend_from_slice(&pfs_key);
        united_key.extend_from_slice(&nfs_key);

        let pfs_kex_len = 1088 + 32 + 16;
        let enc_ticket_len = 32;
        let (padding_len, mut padding_lens, padding_gaps) = create_padding(&self.padding);

        let mut server_hello = Vec::with_capacity(pfs_kex_len + enc_ticket_len + padding_len);
        server_hello.extend_from_slice(mlkem_ct.as_ref());
        server_hello.extend_from_slice(x25519_pub.as_ref());

        let mut aead = AeadState::new(&server_hello, &united_key, use_aes);
        let peer_aead = AeadState::new(&client_pfs_plain[..1184 + 32], &united_key, use_aes);

        let mut ticket = [0u8; 16];
        rand::fill(&mut ticket).map_err(|_| anyhow!("CSPRNG failed"))?;
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        let sec_u16 = (seconds.clamp(0, u16::MAX as i64)) as u16;
        ticket[..2].copy_from_slice(&sec_u16.to_be_bytes());
        if seconds > 0 {
            let now_mono = Instant::now();
            let now_wall = SystemTime::now();
            let expire = TicketExpiry::from_clocks(
                now_mono,
                now_wall,
                Duration::from_secs(seconds as u64 + 120),
            );
            self.store_session(ticket, pfs_key, now_mono, now_wall, expire);
        }

        let tag = nfs_aead.seal_in_place_separate_tag(Some(MAX_NONCE), &[], &mut server_hello)?;
        server_hello.extend_from_slice(&tag);

        let ticket_start = server_hello.len();
        server_hello.extend_from_slice(&ticket);
        let tag = aead.seal_in_place_separate_tag(None, &[], &mut server_hello[ticket_start..])?;
        server_hello.extend_from_slice(&tag);

        let pad_len_start = server_hello.len();
        server_hello.extend_from_slice(&((padding_len - 18) as u16).to_be_bytes());
        let tag = aead.seal_in_place_separate_tag(None, &[], &mut server_hello[pad_len_start..])?;
        server_hello.extend_from_slice(&tag);

        let pad_body_start = server_hello.len();
        server_hello.resize(pad_body_start + (padding_len - 18 - 16), 0);
        let tag =
            aead.seal_in_place_separate_tag(None, &[], &mut server_hello[pad_body_start..])?;
        server_hello.extend_from_slice(&tag);

        padding_lens[0] += pfs_kex_len + enc_ticket_len;
        // Write `server_hello` and read/verify `client_pad` concurrently so large
        // padding over flow-controlled transports (e.g. 64 KiB HTTP/2/gRPC/XHTTP
        // windows) cannot deadlock when both peers fill their send windows.
        let (mut rd, mut wr) = tokio::io::split(conn);
        let write_hello = async {
            let mut offset = 0usize;
            for (idx, l) in padding_lens.iter().enumerate() {
                if *l > 0 {
                    wr.write_all(&server_hello[offset..offset + *l]).await?;
                    wr.flush().await?;
                    offset += *l;
                }
                if let Some(gap) = padding_gaps.get(idx) {
                    if !gap.is_zero() {
                        tokio::time::sleep(*gap).await;
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        };
        let read_client_pad = async {
            let mut client_pad_len_enc = [0u8; 18];
            rd.read_exact(&mut client_pad_len_enc).await?;
            let client_pad_len_plain =
                nfs_aead.open_in_place(None, &[], &mut client_pad_len_enc)?;
            let client_pad_len =
                u16::from_be_bytes([client_pad_len_plain[0], client_pad_len_plain[1]]) as usize;
            let mut client_pad_enc = vec![0u8; client_pad_len];
            rd.read_exact(&mut client_pad_enc).await?;
            nfs_aead.open_in_place(None, &[], &mut client_pad_enc)?;
            Ok::<(), anyhow::Error>(())
        };
        tokio::try_join!(write_hello, read_client_pad)?;
        let conn = rd.unsplit(wr);

        let (out_xor, in_xor) = if self.xor_mode == 2 {
            (
                Some(XorHalf::new(AesCtr::new(&united_key, &ticket)?, 0)),
                Some(XorHalf::new(AesCtr::new(&united_key, &iv)?, 0)),
            )
        } else {
            (None, None)
        };

        Ok(EncryptedStream {
            inner: conn,
            use_aes,
            united_key,
            aead,
            peer_aead: Some(peer_aead),
            peer_padding_len: 0,
            pre_write: None,
            client_0rtt: None,
            xor_mode: self.xor_mode,
            out_xor,
            in_xor,
            write_buf: Vec::new(),
            write_pos: 0,
            read_stage: ReadStage::WaitHeader,
            read_buf: Vec::new(),
            read_raw_start: 0,
            read_plain_start: 0,
            read_plain_end: 0,
            pending_read_err: None,
            direct_read: Arc::new(AtomicBool::new(false)),
            direct_write: Arc::new(AtomicBool::new(false)),
        })
    }
}

// ============================================================================
// AsyncRead / AsyncWrite encrypted stream
// ============================================================================

const ENC_BUF_POOL_LIMIT: usize = 8;
const ENC_BUF_MIN_CAP: usize = 16 * 1024;
const ENC_BUF_MAX_CAP: usize = 132 * 1024;
const ENC_BUF_BUCKET: usize = 16 * 1024;

#[inline]
fn align_enc_cap(min_cap: usize) -> usize {
    let clamped = min_cap.max(ENC_BUF_BUCKET);
    (clamped + (ENC_BUF_BUCKET - 1)) & !(ENC_BUF_BUCKET - 1)
}

thread_local! {
    static ENC_BUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn take_enc_buf(min_cap: usize) -> Vec<u8> {
    let target = align_enc_cap(min_cap);
    let reused = ENC_BUF_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        if let Some(idx) = pool.iter().position(|b| b.capacity() >= min_cap) {
            Some(pool.swap_remove(idx))
        } else {
            pool.pop()
        }
    });
    if let Some(mut buf) = reused {
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve_exact(target);
        }
        return buf;
    }
    Vec::with_capacity(target)
}

fn release_enc_buf(buf: &mut Vec<u8>) {
    let mut old = std::mem::take(buf);
    if old.capacity() >= ENC_BUF_MIN_CAP && old.capacity() <= ENC_BUF_MAX_CAP {
        old.clear();
        let _ = ENC_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < ENC_BUF_POOL_LIMIT {
                pool.push(old);
            }
        });
    }
}

enum ReadStage {
    WaitServerRandom,
    WaitPeerPadding,
    WaitHeader,
    WaitBody { header: [u8; 5], body_len: usize },
}

pub struct EncryptedStream<S> {
    inner: S,
    use_aes: bool,
    united_key: Vec<u8>,
    aead: AeadState,
    peer_aead: Option<AeadState>,
    peer_padding_len: usize,
    pre_write: Option<Vec<u8>>,
    client_0rtt: Option<Arc<ClientInstance>>,
    xor_mode: u32,
    out_xor: Option<XorHalf>,
    in_xor: Option<XorHalf>,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_stage: ReadStage,
    /// Reused read-ahead buffer holding:
    /// `[read_plain_start..read_plain_end]` (leftover decrypted plaintext, if any)
    /// and `[read_raw_start..read_buf.len()]` (unread ciphertext).
    /// Invariant: `0 <= read_plain_start <= read_plain_end <= read_raw_start <= read_buf.len()`.
    read_buf: Vec<u8>,
    read_raw_start: usize,
    read_plain_start: usize,
    read_plain_end: usize,
    pending_read_err: Option<io::Error>,
    direct_read: Arc<AtomicBool>,
    direct_write: Arc<AtomicBool>,
}

impl<S> EncryptedStream<S> {
    pub fn direct_read_control(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.direct_read)
    }

    pub fn direct_write_switch(&self) -> crate::tls_stream::DirectWrite {
        crate::tls_stream::DirectWrite {
            switch: Arc::clone(&self.direct_write),
            socket: None,
        }
    }

    fn invalidate_0rtt_ticket(&mut self) -> bool {
        if let Some(client) = self.client_0rtt.take() {
            let mut st = client.state.write().unwrap();
            if !st.pfs_key.is_empty() && self.united_key.starts_with(&st.pfs_key) {
                st.expire = None;
            }
            true
        } else {
            false
        }
    }
}

impl<S> Drop for EncryptedStream<S> {
    fn drop(&mut self) {
        release_enc_buf(&mut self.write_buf);
        release_enc_buf(&mut self.read_buf);
    }
}

impl<S: AsyncWrite + Unpin> EncryptedStream<S> {
    fn enqueue_pre_write(&mut self) -> io::Result<()> {
        if let Some(pre) = self.pre_write.take() {
            debug_assert_eq!(self.write_pos, self.write_buf.len());
            if self.write_buf.capacity() < pre.len() {
                release_enc_buf(&mut self.write_buf);
                self.write_buf = take_enc_buf(pre.len());
            } else {
                self.write_buf.clear();
            }
            self.write_buf.extend_from_slice(&pre);
            if let Some(ref mut out_xor) = self.out_xor {
                if let Err(e) = out_xor.transform_out(&mut self.write_buf) {
                    release_enc_buf(&mut self.write_buf);
                    self.write_pos = 0;
                    return Err(io::Error::other(e));
                }
            }
            self.write_pos = 0;
        }
        Ok(())
    }

    fn poll_drain_pre_and_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        if self.pre_write.is_some() {
            self.enqueue_pre_write()?;
            ready!(self.poll_drain_write(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write zero byte into encrypted stream",
                )));
            }
            self.write_pos += n;
        }
        // Keep `write_buf` hot across consecutive writes; `poll_flush`,
        // `poll_shutdown`, and `Drop` return it to `ENC_BUF_POOL` when idle.
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for EncryptedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain_write(cx))?;

        if self.direct_write.load(Ordering::Relaxed) {
            if self.pre_write.is_some() {
                self.enqueue_pre_write()?;
                ready!(self.poll_drain_write(cx))?;
            }
            let this = self.get_mut();
            if this.xor_mode != 2 || this.out_xor.is_none() {
                if this.write_buf.capacity() > 0 {
                    release_enc_buf(&mut this.write_buf);
                    this.write_pos = 0;
                }
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
            let total = buf.len().min(MAX_WRITE_BATCH_PLAIN);
            if this.write_buf.capacity() < total {
                release_enc_buf(&mut this.write_buf);
                this.write_buf = take_enc_buf(total);
            } else {
                this.write_buf.clear();
            }
            this.write_buf.extend_from_slice(&buf[..total]);
            if let Some(ref mut out_xor) = this.out_xor {
                if let Err(e) = out_xor.transform_out(&mut this.write_buf) {
                    release_enc_buf(&mut this.write_buf);
                    this.write_pos = 0;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
            this.write_pos = 0;
            let _ = this.poll_drain_write(cx)?;
            return Poll::Ready(Ok(total));
        }

        let total = buf.len().min(MAX_WRITE_BATCH_PLAIN);
        let num_records = total.div_ceil(MAX_RECORD_PLAIN);
        let this = self.get_mut();
        let pre_len = this.pre_write.as_ref().map_or(0, Vec::len);
        let needed = pre_len + total + num_records * (5 + 16);
        if this.write_buf.capacity() < needed {
            release_enc_buf(&mut this.write_buf);
            this.write_buf = take_enc_buf(needed);
        } else {
            this.write_buf.clear();
        }
        if let Some(pre) = this.pre_write.take() {
            this.write_buf.extend_from_slice(&pre);
        }

        for chunk in buf[..total].chunks(MAX_RECORD_PLAIN) {
            let header = encode_header(chunk.len() + 16);
            let is_max = this.aead.nonce == MAX_NONCE;
            let record_start = this.write_buf.len();
            this.write_buf.extend_from_slice(&header);
            let payload_start = this.write_buf.len();
            this.write_buf.extend_from_slice(chunk);
            let tag = match this.aead.seal_in_place_separate_tag(
                None,
                &header,
                &mut this.write_buf[payload_start..],
            ) {
                Ok(t) => t,
                Err(e) => {
                    release_enc_buf(&mut this.write_buf);
                    this.write_pos = 0;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            };
            this.write_buf.extend_from_slice(&tag);
            if is_max {
                this.aead = AeadState::new(
                    &this.write_buf[record_start..],
                    &this.united_key,
                    this.use_aes,
                );
            }
        }

        if let Some(ref mut out_xor) = this.out_xor {
            if let Err(e) = out_xor.transform_out(&mut this.write_buf) {
                release_enc_buf(&mut this.write_buf);
                this.write_pos = 0;
                return Poll::Ready(Err(io::Error::other(e)));
            }
        }

        this.write_pos = 0;
        // Opportunistically push bytes out immediately; if pending, poll_flush/next poll_write will finish.
        let _ = this.poll_drain_write(cx)?;
        Poll::Ready(Ok(total))
    }

    fn is_write_vectored(&self) -> bool {
        if self.direct_write.load(Ordering::Relaxed) && self.xor_mode != 2 {
            self.inner.is_write_vectored()
        } else {
            true
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let total_avail = bufs
            .iter()
            .map(|b| b.len())
            .fold(0usize, usize::saturating_add);
        if total_avail == 0 {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain_write(cx))?;

        if self.direct_write.load(Ordering::Relaxed) {
            if self.pre_write.is_some() {
                self.enqueue_pre_write()?;
                ready!(self.poll_drain_write(cx))?;
            }
            let this = self.get_mut();
            if this.xor_mode != 2 || this.out_xor.is_none() {
                if this.write_buf.capacity() > 0 {
                    release_enc_buf(&mut this.write_buf);
                    this.write_pos = 0;
                }
                return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
            }
            let total = total_avail.min(MAX_WRITE_BATCH_PLAIN);
            if this.write_buf.capacity() < total {
                release_enc_buf(&mut this.write_buf);
                this.write_buf = take_enc_buf(total);
            } else {
                this.write_buf.clear();
            }
            let mut remaining = total;
            for slice in bufs {
                if remaining == 0 {
                    break;
                }
                if slice.is_empty() {
                    continue;
                }
                let take = remaining.min(slice.len());
                this.write_buf.extend_from_slice(&slice[..take]);
                remaining -= take;
            }
            if let Some(ref mut out_xor) = this.out_xor {
                if let Err(e) = out_xor.transform_out(&mut this.write_buf) {
                    release_enc_buf(&mut this.write_buf);
                    this.write_pos = 0;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
            this.write_pos = 0;
            let _ = this.poll_drain_write(cx)?;
            return Poll::Ready(Ok(total));
        }

        let total = total_avail.min(MAX_WRITE_BATCH_PLAIN);
        let num_records = total.div_ceil(MAX_RECORD_PLAIN);
        let this = self.get_mut();
        let pre_len = this.pre_write.as_ref().map_or(0, Vec::len);
        let needed = pre_len + total + num_records * (5 + 16);
        if this.write_buf.capacity() < needed {
            release_enc_buf(&mut this.write_buf);
            this.write_buf = take_enc_buf(needed);
        } else {
            this.write_buf.clear();
        }
        if let Some(pre) = this.pre_write.take() {
            this.write_buf.extend_from_slice(&pre);
        }

        let mut remaining = total;
        let mut slice_idx = 0usize;
        let mut slice_off = 0usize;

        while remaining > 0 {
            let chunk_len = remaining.min(MAX_RECORD_PLAIN);
            let header = encode_header(chunk_len + 16);
            let is_max = this.aead.nonce == MAX_NONCE;
            let record_start = this.write_buf.len();
            this.write_buf.extend_from_slice(&header);
            let payload_start = this.write_buf.len();

            let mut need = chunk_len;
            while need > 0 {
                let slice = &bufs[slice_idx][slice_off..];
                if slice.is_empty() {
                    slice_idx += 1;
                    slice_off = 0;
                    continue;
                }
                let take = need.min(slice.len());
                this.write_buf.extend_from_slice(&slice[..take]);
                slice_off += take;
                if slice_off == bufs[slice_idx].len() {
                    slice_idx += 1;
                    slice_off = 0;
                }
                need -= take;
            }

            let tag = match this.aead.seal_in_place_separate_tag(
                None,
                &header,
                &mut this.write_buf[payload_start..],
            ) {
                Ok(t) => t,
                Err(e) => {
                    release_enc_buf(&mut this.write_buf);
                    this.write_pos = 0;
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            };
            this.write_buf.extend_from_slice(&tag);
            if is_max {
                this.aead = AeadState::new(
                    &this.write_buf[record_start..],
                    &this.united_key,
                    this.use_aes,
                );
            }
            remaining -= chunk_len;
        }

        if let Some(ref mut out_xor) = this.out_xor {
            if let Err(e) = out_xor.transform_out(&mut this.write_buf) {
                release_enc_buf(&mut this.write_buf);
                this.write_pos = 0;
                return Poll::Ready(Err(io::Error::other(e)));
            }
        }

        this.write_pos = 0;
        let _ = this.poll_drain_write(cx)?;
        Poll::Ready(Ok(total))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_pre_and_write(cx))?;
        release_enc_buf(&mut self.write_buf);
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_pre_and_write(cx))?;
        release_enc_buf(&mut self.write_buf);
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> EncryptedStream<S> {
    /// Ensures `self.read_buf[self.read_raw_start..]` holds at least `need` unread bytes.
    /// Must only be called when no leftover decrypted plaintext remains in `self.read_buf`.
    fn poll_fill_raw(
        &mut self,
        cx: &mut Context<'_>,
        need: usize,
        allow_clean_eof: bool,
    ) -> Poll<io::Result<bool>> {
        debug_assert_eq!(self.read_plain_start, self.read_plain_end);
        let min_cap = READ_AHEAD_CAP.max(need);
        if self.read_buf.capacity() < min_cap {
            if self.read_raw_start == self.read_buf.len() {
                self.read_buf = take_enc_buf(min_cap);
                self.read_raw_start = 0;
            } else {
                self.read_buf.reserve_exact(min_cap - self.read_buf.len());
            }
        }

        while self.read_buf.len() - self.read_raw_start < need {
            let unread = self.read_buf.len() - self.read_raw_start;
            if unread == 0 {
                self.read_buf.clear();
                self.read_raw_start = 0;
            } else if self.read_buf.capacity() - self.read_raw_start < need
                || (self.read_buf.capacity() - self.read_buf.len() < 16 * 1024
                    && self.read_raw_start >= 16 * 1024)
            {
                self.read_buf.copy_within(self.read_raw_start.., 0);
                self.read_buf.truncate(unread);
                self.read_raw_start = 0;
            }

            let spare = self.read_buf.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(spare);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    if self.read_raw_start == self.read_buf.len()
                        && self.read_plain_start == self.read_plain_end
                    {
                        self.read_raw_start = 0;
                        self.read_plain_start = 0;
                        self.read_plain_end = 0;
                        release_enc_buf(&mut self.read_buf);
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) => {
                    if self.read_raw_start == self.read_buf.len()
                        && self.read_plain_start == self.read_plain_end
                    {
                        self.read_raw_start = 0;
                        self.read_plain_start = 0;
                        self.read_plain_end = 0;
                        release_enc_buf(&mut self.read_buf);
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        if allow_clean_eof && self.read_raw_start == self.read_buf.len() {
                            self.read_raw_start = 0;
                            release_enc_buf(&mut self.read_buf);
                            return Poll::Ready(Ok(false));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "unexpected EOF in VLESS encrypted stream",
                        )));
                    }
                    let new_len = self.read_buf.len() + n;
                    // SAFETY: `ReadBuf::uninit(spare)` guarantees that `rb.filled().len() == n`
                    // contiguous bytes starting at `spare.as_mut_ptr()` were initialized by `poll_read`.
                    unsafe {
                        self.read_buf.set_len(new_len);
                    }
                }
            }
        }
        Poll::Ready(Ok(true))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for EncryptedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = self.get_mut();
        let mut wrote_any = false;

        if this.read_plain_start < this.read_plain_end {
            let avail = &this.read_buf[this.read_plain_start..this.read_plain_end];
            let n = avail.len().min(dst.remaining());
            dst.put_slice(&avail[..n]);
            this.read_plain_start += n;
            wrote_any = n > 0;
            if this.read_plain_start == this.read_plain_end {
                this.read_plain_start = 0;
                this.read_plain_end = 0;
                if this.read_raw_start == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_raw_start = 0;
                }
            }
            if dst.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
        }

        loop {
            if this.pending_read_err.is_some() {
                if wrote_any {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(this.pending_read_err.take().unwrap()));
            }

            if this.direct_read.load(Ordering::Relaxed) {
                if wrote_any {
                    return Poll::Ready(Ok(()));
                }
                let unread = this.read_buf.len() - this.read_raw_start;
                if unread > 0 {
                    let start = this.read_raw_start;
                    let take = unread.min(dst.remaining());
                    if this.xor_mode == 2 {
                        if let Some(ref mut in_xor) = this.in_xor {
                            if let Err(e) =
                                in_xor.transform_in(&mut this.read_buf[start..start + take])
                            {
                                this.read_raw_start += take;
                                return Poll::Ready(Err(io::Error::other(e)));
                            }
                        }
                    }
                    dst.put_slice(&this.read_buf[start..start + take]);
                    this.read_raw_start += take;
                    if this.read_raw_start == this.read_buf.len() {
                        this.read_raw_start = 0;
                        this.read_plain_start = 0;
                        this.read_plain_end = 0;
                        release_enc_buf(&mut this.read_buf);
                    }
                    return Poll::Ready(Ok(()));
                }
                if this.read_buf.capacity() > 0 {
                    this.read_raw_start = 0;
                    this.read_plain_start = 0;
                    this.read_plain_end = 0;
                    release_enc_buf(&mut this.read_buf);
                }
                let before = dst.filled().len();
                ready!(Pin::new(&mut this.inner).poll_read(cx, dst))?;
                let after = dst.filled().len();
                if after > before && this.xor_mode == 2 {
                    if let Some(ref mut in_xor) = this.in_xor {
                        in_xor
                            .transform_in(&mut dst.filled_mut()[before..after])
                            .map_err(io::Error::other)?;
                    }
                }
                return Poll::Ready(Ok(()));
            }

            match this.read_stage {
                ReadStage::WaitServerRandom => {
                    if this.read_buf.len() - this.read_raw_start < 16 {
                        if wrote_any {
                            return Poll::Ready(Ok(()));
                        }
                        match ready!(this.poll_fill_raw(cx, 16, false)) {
                            Ok(true) => {}
                            Ok(false) => {
                                this.invalidate_0rtt_ticket();
                                return Poll::Ready(Ok(()));
                            }
                            Err(err) => {
                                this.invalidate_0rtt_ticket();
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                    let mut server_random = [0u8; 16];
                    server_random.copy_from_slice(
                        &this.read_buf[this.read_raw_start..this.read_raw_start + 16],
                    );
                    this.read_raw_start += 16;
                    if this.read_raw_start == this.read_buf.len() {
                        this.read_buf.clear();
                        this.read_raw_start = 0;
                    }
                    this.peer_aead = Some(AeadState::new(
                        &server_random,
                        &this.united_key,
                        this.use_aes,
                    ));
                    if this.xor_mode == 2 {
                        let ctr = match AesCtr::new(&this.united_key, &server_random) {
                            Ok(c) => c,
                            Err(e) => {
                                this.invalidate_0rtt_ticket();
                                let err = io::Error::other(e);
                                if wrote_any {
                                    this.pending_read_err = Some(err);
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(err));
                            }
                        };
                        this.in_xor = Some(XorHalf::new(ctr, 0));
                    }
                    this.read_stage = if this.peer_padding_len > 0 {
                        ReadStage::WaitPeerPadding
                    } else {
                        ReadStage::WaitHeader
                    };
                }
                ReadStage::WaitPeerPadding => {
                    let pad_len = this.peer_padding_len;
                    if this.read_buf.len() - this.read_raw_start < pad_len {
                        if wrote_any {
                            return Poll::Ready(Ok(()));
                        }
                        let ok = ready!(this.poll_fill_raw(cx, pad_len, false))?;
                        if !ok {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    let start = this.read_raw_start;
                    let end = start + pad_len;
                    if let Some(ref mut in_xor) = this.in_xor {
                        if let Err(e) = in_xor.transform_in(&mut this.read_buf[start..end]) {
                            this.read_raw_start = end;
                            this.peer_padding_len = 0;
                            this.read_stage = ReadStage::WaitHeader;
                            let err = io::Error::other(e);
                            if wrote_any {
                                this.pending_read_err = Some(err);
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(err));
                        }
                    }
                    let open_res = this
                        .peer_aead
                        .as_mut()
                        .unwrap()
                        .open_in_place(None, &[], &mut this.read_buf[start..end])
                        .map(|_| ());
                    this.read_raw_start = end;
                    if this.read_raw_start == this.read_buf.len() {
                        this.read_buf.clear();
                        this.read_raw_start = 0;
                    }
                    this.peer_padding_len = 0;
                    this.read_stage = ReadStage::WaitHeader;
                    if let Err(e) = open_res {
                        let err = io::Error::new(io::ErrorKind::InvalidData, e);
                        if wrote_any {
                            this.pending_read_err = Some(err);
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(err));
                    }
                }
                ReadStage::WaitHeader => {
                    if this.read_buf.len() - this.read_raw_start < 5 {
                        if wrote_any {
                            return Poll::Ready(Ok(()));
                        }
                        match ready!(this.poll_fill_raw(cx, 5, true)) {
                            Ok(true) => {}
                            Ok(false) => {
                                this.invalidate_0rtt_ticket();
                                return Poll::Ready(Ok(()));
                            }
                            Err(err) => {
                                this.invalidate_0rtt_ticket();
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                    let start = this.read_raw_start;
                    let end = start + 5;
                    if let Some(ref mut in_xor) = this.in_xor {
                        if let Err(e) = in_xor.transform_in(&mut this.read_buf[start..end]) {
                            this.read_raw_start = end;
                            this.invalidate_0rtt_ticket();
                            let err = io::Error::other(e);
                            if wrote_any {
                                this.pending_read_err = Some(err);
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(err));
                        }
                    }
                    let header = [
                        this.read_buf[start],
                        this.read_buf[start + 1],
                        this.read_buf[start + 2],
                        this.read_buf[start + 3],
                        this.read_buf[start + 4],
                    ];
                    this.read_raw_start = end;
                    if this.read_raw_start == this.read_buf.len() {
                        this.read_buf.clear();
                        this.read_raw_start = 0;
                    }
                    let body_len = match decode_header(&header) {
                        Ok(l) => l,
                        Err(e) => {
                            let err = if this.invalidate_0rtt_ticket() {
                                io::Error::new(io::ErrorKind::InvalidData, "new handshake needed")
                            } else {
                                io::Error::new(io::ErrorKind::InvalidData, e)
                            };
                            if wrote_any {
                                this.pending_read_err = Some(err);
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(err));
                        }
                    };
                    this.read_stage = ReadStage::WaitBody { header, body_len };
                }
                ReadStage::WaitBody { header, body_len } => {
                    if this.read_buf.len() - this.read_raw_start < body_len {
                        if wrote_any {
                            return Poll::Ready(Ok(()));
                        }
                        match ready!(this.poll_fill_raw(cx, body_len, false)) {
                            Ok(true) => {}
                            Ok(false) => {
                                this.invalidate_0rtt_ticket();
                                return Poll::Ready(Ok(()));
                            }
                            Err(err) => {
                                this.invalidate_0rtt_ticket();
                                return Poll::Ready(Err(err));
                            }
                        }
                    }
                    let start = this.read_raw_start;
                    let end = start + body_len;
                    if let Some(ref mut in_xor) = this.in_xor {
                        if let Err(e) = in_xor.transform_in(&mut this.read_buf[start..end]) {
                            this.read_raw_start = end;
                            this.read_stage = ReadStage::WaitHeader;
                            this.invalidate_0rtt_ticket();
                            let err = io::Error::other(e);
                            if wrote_any {
                                this.pending_read_err = Some(err);
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(err));
                        }
                    }
                    let is_max = this.peer_aead.as_ref().unwrap().nonce == MAX_NONCE;
                    let new_aead = if is_max {
                        let mut ctx = Vec::with_capacity(5 + body_len);
                        ctx.extend_from_slice(&header);
                        ctx.extend_from_slice(&this.read_buf[start..end]);
                        Some(AeadState::new(&ctx, &this.united_key, this.use_aes))
                    } else {
                        None
                    };
                    let open_res = this
                        .peer_aead
                        .as_mut()
                        .unwrap()
                        .open_in_place(None, &header, &mut this.read_buf[start..end])
                        .map(|p| p.len());
                    if let Some(next) = new_aead {
                        this.peer_aead = Some(next);
                    }
                    this.read_raw_start = end;
                    this.read_stage = ReadStage::WaitHeader;
                    let plain_len = match open_res {
                        Ok(l) => {
                            this.client_0rtt = None;
                            l
                        }
                        Err(e) => {
                            if this.read_raw_start == this.read_buf.len() {
                                this.read_buf.clear();
                                this.read_raw_start = 0;
                            }
                            let err = if this.invalidate_0rtt_ticket() {
                                io::Error::new(io::ErrorKind::InvalidData, "new handshake needed")
                            } else {
                                io::Error::new(io::ErrorKind::InvalidData, e)
                            };
                            if wrote_any {
                                this.pending_read_err = Some(err);
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(err));
                        }
                    };
                    let n = plain_len.min(dst.remaining());
                    dst.put_slice(&this.read_buf[start..start + n]);
                    if n > 0 {
                        wrote_any = true;
                    }
                    if n < plain_len {
                        this.read_plain_start = start + n;
                        this.read_plain_end = start + plain_len;
                        return Poll::Ready(Ok(()));
                    }
                    if this.read_raw_start == this.read_buf.len() {
                        this.read_buf.clear();
                        this.read_raw_start = 0;
                    }
                    if dst.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_derive_key_raw_matches_crate_for_utf8_and_handles_binary() {
        for ctx in ["VLESS", "", "short context", &"a".repeat(2500)] {
            for key in [b"secret".as_slice(), &[0x42u8; 96], &[0x11u8; 3000]] {
                assert_eq!(
                    blake3_derive_key_raw(ctx.as_bytes(), key),
                    blake3::derive_key(ctx, key)
                );
            }
        }
        // Arbitrary non-UTF-8 binary context must not panic, must be deterministic,
        // and must match xcommon::blake3_ctx::derive_key bit-for-bit.
        let bin_ctx = [0xffu8, 0xfe, 0x00, 0x80, 0xc3, 0x28, 0xaa, 0xbb];
        let a = blake3_derive_key_raw(&bin_ctx, b"key-material");
        let b = blake3_derive_key_raw(&bin_ctx, b"key-material");
        assert_eq!(a, b);
        assert_eq!(
            a,
            xcommon::blake3_ctx::derive_key(&bin_ctx, b"key-material")
        );
    }

    #[test]
    fn mlkem768_seed_round_trip_encap_decap() {
        let (seed, ek_bytes) = generate_mlkem768_seed().unwrap();
        assert_eq!(ek_bytes.len(), 1184);
        let (ek_again, dk) = mlkem768_from_seed(&seed).unwrap();
        assert_eq!(ek_bytes, ek_again);
        let ek = EncapsulationKey::new(&ML_KEM_768, &ek_bytes).unwrap();
        let (ct, ss_client) = ek.encapsulate().unwrap();
        let ss_server = dk.decapsulate(ct).unwrap();
        assert_eq!(ss_client.as_ref(), ss_server.as_ref());
    }

    #[tokio::test]
    async fn vless_encryption_all_modes_and_0rtt_round_trip() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        let (mlkem_seed, mlkem_pub) = generate_mlkem768_seed().unwrap();
        let mlkem_seed_b64 = URL_SAFE_NO_PAD.encode(mlkem_seed);
        let mlkem_pub_b64 = URL_SAFE_NO_PAD.encode(mlkem_pub);

        let key_pairs = [
            (x25519.private_key.as_str(), x25519.public_key.as_str()),
            (mlkem_seed_b64.as_str(), mlkem_pub_b64.as_str()),
        ];

        for (sk, pk) in key_pairs {
            for mode in ["native", "xorpub", "random"] {
                let dec_str = format!("mlkem768x25519plus.{mode}.600s.100-35-50.{sk}");
                let enc_str = format!("mlkem768x25519plus.{mode}.0rtt.100-35-50.{pk}");
                let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
                let client = ClientInstance::parse(&enc_str).unwrap().unwrap();

                // Connection 1: 1-RTT (populates 0-RTT ticket)
                // Connection 2: 0-RTT (uses cached ticket)
                for round in 0..2 {
                    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
                    let srv = server.clone();
                    let cli = client.clone();

                    let msg = format!("hello-vless-enc-{mode}-round-{round}");
                    let reply = format!("reply-vless-enc-{mode}-round-{round}");

                    let client_task = async {
                        let mut c_stream = cli.handshake(c_io).await.unwrap();
                        c_stream.write_all(msg.as_bytes()).await.unwrap();
                        c_stream.flush().await.unwrap();
                        let mut got = vec![0u8; reply.len()];
                        c_stream.read_exact(&mut got).await.unwrap();
                        assert_eq!(got, reply.as_bytes());
                    };
                    let server_task = async {
                        let mut s_stream = srv.handshake(s_io).await.unwrap();
                        let mut got = vec![0u8; msg.len()];
                        s_stream.read_exact(&mut got).await.unwrap();
                        assert_eq!(got, msg.as_bytes());
                        s_stream.write_all(reply.as_bytes()).await.unwrap();
                        s_stream.flush().await.unwrap();
                    };
                    tokio::join!(client_task, server_task);
                }
            }
        }
    }

    #[tokio::test]
    async fn ticket_noise_never_parses_as_a_record_header() {
        let (mut client, mut server) = tokio::io::duplex(8192);
        send_ticket_noise(&mut server).await;
        drop(server);
        let mut noise = Vec::new();
        client.read_to_end(&mut noise).await.unwrap();
        assert!((1279..2279).contains(&noise.len()));
        assert!(decode_header(&[noise[16], noise[17], noise[18], noise[19], noise[20]]).is_err());
    }

    #[test]
    fn aes_hardware_detection_does_not_panic() {
        let _ = has_aes_hardware();
    }

    #[test]
    fn server_sessions_and_seen_nfs_keys_are_bounded() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        let dec_str = format!(
            "mlkem768x25519plus.native.600s.100-35-50.{}",
            x25519.private_key
        );
        let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
        let now = Instant::now();
        let now_wall = SystemTime::now();
        for i in 0..(MAX_SERVER_SESSIONS + 64) {
            let mut ticket = [0u8; 16];
            ticket[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let expire =
                TicketExpiry::from_clocks(now, now_wall, Duration::from_secs(600 + i as u64));
            server.store_session(ticket, vec![0u8; 64], now, now_wall, expire);
        }
        assert!(server.sessions.read().unwrap().len() <= MAX_SERVER_SESSIONS);

        let session = ServerSession {
            pfs_key: vec![0u8; 64],
            expire: TicketExpiry::from_clocks(now, now_wall, Duration::from_secs(600)),
            seen_nfs_keys: std::sync::Mutex::new(std::collections::HashSet::new()),
            seen_nfs_keys_len: AtomicUsize::new(0),
        };
        for i in 0..MAX_SEEN_NFS_KEYS_PER_SESSION {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(session.record_nfs_key(key).is_ok());
        }
        // Replay is rejected.
        assert!(session.record_nfs_key([0u8; 32]).is_err());
        // A full session is no longer offered for resumption.
        assert!(!session.is_resumable(now, now_wall));
        // Beyond cap is rejected.
        let mut extra = [0u8; 32];
        extra[..8].copy_from_slice(&(MAX_SEEN_NFS_KEYS_PER_SESSION as u64).to_be_bytes());
        assert!(session.record_nfs_key(extra).is_err());
        assert_eq!(
            session.seen_nfs_keys.lock().unwrap().len(),
            MAX_SEEN_NFS_KEYS_PER_SESSION
        );
    }

    #[test]
    fn zero_rtt_ticket_expires_on_wall_clock_even_if_monotonic_paused() {
        let mono = Instant::now();
        let wall = SystemTime::now();
        let exp = TicketExpiry::from_clocks(mono, wall, Duration::from_secs(60));
        assert!(exp.is_valid(mono, wall));
        assert!(exp.is_valid(
            mono + Duration::from_secs(30),
            wall + Duration::from_secs(30)
        ));
        // Monotonic clock paused (e.g., system suspend), wall clock advanced past TTL.
        assert!(!exp.is_valid(mono, wall + Duration::from_secs(60)));
        assert!(!exp.is_valid(mono, wall + Duration::from_secs(120)));
        // Wall clock unchanged (e.g., NTP step back), monotonic clock advanced past TTL.
        assert!(!exp.is_valid(mono + Duration::from_secs(60), wall));
    }

    #[test]
    fn aes_ctr_chunked_matches_streaming_and_small_fast_path() {
        let key = b"test-aes-ctr-key";
        let iv = [0x33u8; 16];
        let mut full = vec![0u8; 2500];
        for (i, b) in full.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        let mut split = full.clone();

        let mut ctr1 = AesCtr::new(key, &iv).unwrap();
        ctr1.xor_in_place(&mut full).unwrap();

        let mut ctr2 = AesCtr::new(key, &iv).unwrap();
        let mut off = 0usize;
        for step in [5usize, 13, 32, 33, 500, 1024, 1025] {
            let end = (off + step).min(split.len());
            ctr2.xor_in_place(&mut split[off..end]).unwrap();
            off = end;
            if off == split.len() {
                break;
            }
        }
        if off < split.len() {
            ctr2.xor_in_place(&mut split[off..]).unwrap();
        }
        assert_eq!(full, split);
    }

    #[tokio::test]
    async fn vless_encryption_batched_vectored_and_short_reads() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        for mode in ["native", "random"] {
            let dec_str = format!(
                "mlkem768x25519plus.{mode}.600s.100-35-50.{}",
                x25519.private_key
            );
            let enc_str = format!(
                "mlkem768x25519plus.{mode}.0rtt.100-35-50.{}",
                x25519.public_key
            );
            let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
            let client = ClientInstance::parse(&enc_str).unwrap().unwrap();

            for _round in 0..2 {
                let (c_io, s_io) = tokio::io::duplex(256 * 1024);
                let srv = server.clone();
                let cli = client.clone();

                let large: Vec<u8> = (0..150_000usize).map(|i| (i * 17 + 3) as u8).collect();
                let expected_c2s = large.clone();
                let s2c_buf = large[..25000].to_vec();
                let expected_s2c = s2c_buf.clone();

                let client_task = async move {
                    let mut c_stream = cli.handshake(c_io).await.unwrap();
                    c_stream.write_all(&large).await.unwrap();
                    c_stream.flush().await.unwrap();

                    // Read reply with mixed short and large buffers to exercise plain_start..plain_end.
                    let mut got = Vec::with_capacity(expected_s2c.len());
                    let mut tiny = [0u8; 7];
                    while got.len() < 70 {
                        let n = c_stream.read(&mut tiny).await.unwrap();
                        assert!(n > 0);
                        got.extend_from_slice(&tiny[..n]);
                    }
                    let mut rest = vec![0u8; expected_s2c.len() - got.len()];
                    c_stream.read_exact(&mut rest).await.unwrap();
                    got.extend_from_slice(&rest);
                    assert_eq!(got, expected_s2c);
                };

                let server_task = async move {
                    let mut s_stream = srv.handshake(s_io).await.unwrap();
                    let mut got = vec![0u8; expected_c2s.len()];
                    s_stream.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, expected_c2s);

                    // Write reply via write_vectored crossing record boundaries.
                    let mut parts: Vec<&[u8]> = vec![
                        b"",
                        &s2c_buf[..5000],
                        b"",
                        &s2c_buf[5000..15000],
                        &s2c_buf[15000..25000],
                    ];
                    let mut written = 0usize;
                    while written < s2c_buf.len() {
                        let io_slices: Vec<io::IoSlice<'_>> =
                            parts.iter().map(|s| io::IoSlice::new(s)).collect();
                        let n = s_stream.write_vectored(&io_slices).await.unwrap();
                        assert!(n > 0);
                        written += n;
                        let mut skip = n;
                        let mut next: Vec<&[u8]> = Vec::new();
                        for s in parts {
                            if skip >= s.len() {
                                skip -= s.len();
                            } else {
                                next.push(&s[skip..]);
                                skip = 0;
                            }
                        }
                        parts = next;
                    }
                    s_stream.flush().await.unwrap();
                };

                tokio::join!(client_task, server_task);
            }
        }
    }

    #[test]
    fn aes_ctr_keystream_cache_matches_single_shot_stream() {
        let key = b"aes-ctr-cache-test-key-material!";
        let iv = [0x42u8; 16];
        let payload: Vec<u8> = (0..4096usize).map(|i| (i * 31 + 7) as u8).collect();

        // Reference: single-shot AES-256-CTR transform over the entire buffer.
        let mut reference = payload.clone();
        let mut ctr_ref = AesCtr::new(key, &iv).unwrap();
        ctr_ref.xor_in_place(&mut reference).unwrap();

        // Chunked: mix of 5-byte headers, partial headers, 32/33/127/128/129/256-byte
        // blocks crossing the 128-byte keystream cache boundary repeatedly.
        let mut chunked = payload.clone();
        let mut ctr_chunked = AesCtr::new(key, &iv).unwrap();
        let sizes = [
            5, 5, 5, 2, 3, 1, 4, 5, 32, 33, 5, 127, 5, 128, 5, 129, 256, 5, 5, 5, 17, 64, 5,
        ];
        let mut pos = 0usize;
        let mut idx = 0usize;
        while pos < chunked.len() {
            let take = sizes[idx % sizes.len()].min(chunked.len() - pos);
            ctr_chunked
                .xor_in_place(&mut chunked[pos..pos + take])
                .unwrap();
            pos += take;
            idx += 1;
        }
        assert_eq!(chunked, reference);

        // Decrypting with a fresh stream in 5-byte steps recovers exact plaintext.
        let mut ctr_dec = AesCtr::new(key, &iv).unwrap();
        for chunk in chunked.chunks_mut(5) {
            ctr_dec.xor_in_place(chunk).unwrap();
        }
        assert_eq!(chunked, payload);
    }

    #[tokio::test]
    async fn encrypted_stream_vision_direct_copy_native_and_random() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        for mode in ["native", "random"] {
            let dec_str = format!(
                "mlkem768x25519plus.{mode}.600s.100-35-50.{}",
                x25519.private_key
            );
            let enc_str = format!(
                "mlkem768x25519plus.{mode}.1rtt.100-35-50.{}",
                x25519.public_key
            );
            let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
            let client = ClientInstance::parse(&enc_str).unwrap().unwrap();

            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let (mut c_stream, mut s_stream) =
                tokio::try_join!(client.handshake(c_io), server.handshake(s_io)).unwrap();

            let c_direct_read = c_stream.direct_read_control();
            let c_direct_write = c_stream.direct_write_switch();
            let s_direct_read = s_stream.direct_read_control();
            let s_direct_write = s_stream.direct_write_switch();
            assert!(c_direct_write.socket.is_none());
            assert!(s_direct_write.socket.is_none());

            // Pre-DIRECT AEAD phase (simulating Vision DIRECT command frame) followed
            // immediately by raw inner TLS 1.3 Application Data records in one flight,
            // exercising buffered read_buf handoff + streaming inner reads/writes.
            let pre_c2s = b"vision-direct-frame-c2s";
            let pre_s2c = b"vision-direct-frame-s2c";
            let mut inner_tls_c2s = Vec::new();
            for chunk_len in [37usize, 512, 4096] {
                inner_tls_c2s.extend_from_slice(&[0x17, 0x03, 0x03]);
                inner_tls_c2s.extend_from_slice(&(chunk_len as u16).to_be_bytes());
                inner_tls_c2s.extend((0..chunk_len).map(|i| (i.wrapping_mul(13) ^ 0x5a) as u8));
            }
            let mut inner_tls_s2c = Vec::new();
            for chunk_len in [19usize, 1024, 3000] {
                inner_tls_s2c.extend_from_slice(&[0x17, 0x03, 0x03]);
                inner_tls_s2c.extend_from_slice(&(chunk_len as u16).to_be_bytes());
                inner_tls_s2c.extend((0..chunk_len).map(|i| (i.wrapping_mul(29) ^ 0xa5) as u8));
            }

            let expected_c2s = inner_tls_c2s.clone();
            let expected_s2c = inner_tls_s2c.clone();

            let client_task = async move {
                // 1. Send pre-DIRECT AEAD record, flush, switch write to direct, and pipeline raw inner TLS.
                c_stream.write_all(pre_c2s).await.unwrap();
                c_stream.flush().await.unwrap();
                c_direct_write.switch.store(true, Ordering::Relaxed);
                // Split across header/payload boundaries and exercise both write & write_vectored.
                c_stream.write_all(&inner_tls_c2s[..3]).await.unwrap();
                let slices = [
                    io::IoSlice::new(&inner_tls_c2s[3..42]),
                    io::IoSlice::new(&inner_tls_c2s[42..]),
                ];
                let mut off = 3usize;
                let mut rem_slices = slices.as_slice();
                while off < inner_tls_c2s.len() {
                    let n = c_stream.write_vectored(rem_slices).await.unwrap();
                    assert!(n > 0);
                    off += n;
                    if off >= 42 {
                        break;
                    }
                    rem_slices = &[];
                }
                if off < inner_tls_c2s.len() {
                    c_stream.write_all(&inner_tls_c2s[off..]).await.unwrap();
                }
                c_stream.flush().await.unwrap();

                // 2. Read exact pre-DIRECT AEAD frame, switch read to direct, read raw inner TLS.
                let mut got_pre = vec![0u8; pre_s2c.len()];
                c_stream.read_exact(&mut got_pre).await.unwrap();
                assert_eq!(got_pre, pre_s2c);
                c_direct_read.store(true, Ordering::Relaxed);

                let mut got_raw = vec![0u8; expected_s2c.len()];
                c_stream.read_exact(&mut got_raw).await.unwrap();
                assert_eq!(got_raw, expected_s2c);
            };

            let server_task = async move {
                let mut got_pre = vec![0u8; pre_c2s.len()];
                s_stream.read_exact(&mut got_pre).await.unwrap();
                assert_eq!(got_pre, pre_c2s);
                s_direct_read.store(true, Ordering::Relaxed);

                // Read raw inner TLS with mixed tiny + large reads to exercise read_buf + inner path.
                let mut got_raw = Vec::with_capacity(expected_c2s.len());
                let mut tiny = [0u8; 7];
                while got_raw.len() < 35 {
                    let n = s_stream.read(&mut tiny).await.unwrap();
                    assert!(n > 0);
                    got_raw.extend_from_slice(&tiny[..n]);
                }
                let mut rest = vec![0u8; expected_c2s.len() - got_raw.len()];
                s_stream.read_exact(&mut rest).await.unwrap();
                got_raw.extend_from_slice(&rest);
                assert_eq!(got_raw, expected_c2s);

                s_stream.write_all(pre_s2c).await.unwrap();
                s_stream.flush().await.unwrap();
                s_direct_write.switch.store(true, Ordering::Relaxed);
                s_stream.write_all(&inner_tls_s2c).await.unwrap();
                s_stream.flush().await.unwrap();
            };

            tokio::join!(client_task, server_task);
        }
    }

    #[tokio::test]
    async fn zero_rtt_ticket_invalidated_on_wait_server_random_header_and_body_failures() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        let dec_str = format!(
            "mlkem768x25519plus.native.600s.100-35-50.{}",
            x25519.private_key
        );
        let enc_str = format!(
            "mlkem768x25519plus.native.0rtt.100-35-50.{}",
            x25519.public_key
        );
        let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
        let client = ClientInstance::parse(&enc_str).unwrap().unwrap();

        let populate_ticket = |client: Arc<ClientInstance>, server: Arc<ServerInstance>| async move {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let (mut c_stream, mut s_stream) =
                tokio::try_join!(client.handshake(c_io), server.handshake(s_io)).unwrap();
            c_stream.write_all(b"seed").await.unwrap();
            c_stream.flush().await.unwrap();
            let mut b = [0u8; 4];
            s_stream.read_exact(&mut b).await.unwrap();
            assert!(client.state.read().unwrap().expire.is_some());
        };

        // Case 1: Early EOF in WaitServerRandom (< 16 bytes) invalidates cached 0-RTT ticket.
        populate_ticket(client.clone(), server.clone()).await;
        {
            let (c_io, mut s_io) = tokio::io::duplex(4096);
            let mut c_stream = client.handshake(c_io).await.unwrap();
            assert!(c_stream.client_0rtt.is_some());
            s_io.write_all(&[0x11; 8]).await.unwrap();
            drop(s_io);
            let mut buf = [0u8; 16];
            assert!(c_stream.read(&mut buf).await.is_err());
            assert!(client.state.read().unwrap().expire.is_none());
        }

        // Case 2: Early EOF in WaitHeader (16 bytes server_random + 3 truncated header bytes).
        populate_ticket(client.clone(), server.clone()).await;
        {
            let (c_io, mut s_io) = tokio::io::duplex(4096);
            let mut c_stream = client.handshake(c_io).await.unwrap();
            assert!(c_stream.client_0rtt.is_some());
            s_io.write_all(&[0x22; 19]).await.unwrap();
            drop(s_io);
            let mut buf = [0u8; 16];
            assert!(c_stream.read(&mut buf).await.is_err());
            assert!(client.state.read().unwrap().expire.is_none());
        }

        // Case 3: Valid header [0x17, 0x03, 0x03, 0x00, 0x14] followed by forged AEAD body
        // fails in WaitBody and still invalidates the cached 0-RTT ticket.
        populate_ticket(client.clone(), server.clone()).await;
        {
            let (c_io, mut s_io) = tokio::io::duplex(4096);
            let mut c_stream = client.handshake(c_io).await.unwrap();
            assert!(c_stream.client_0rtt.is_some());
            let mut bad = vec![0x33u8; 16]; // server_random
            bad.extend_from_slice(&encode_header(20)); // valid 5-byte header (4B plain + 16B tag)
            bad.extend_from_slice(&[0xAAu8; 20]); // forged body
            s_io.write_all(&bad).await.unwrap();
            drop(s_io);
            let mut buf = [0u8; 16];
            assert!(c_stream.read(&mut buf).await.is_err());
            assert!(client.state.read().unwrap().expire.is_none());
        }
    }

    #[tokio::test]
    async fn one_rtt_large_padding_over_64k_duplex_does_not_deadlock() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        // ~65 KiB padding on both client and server over a 64 KiB duplex stream.
        let dec_str = format!(
            "mlkem768x25519plus.native.600s.100-65000-65000.{}",
            x25519.private_key
        );
        let enc_str = format!(
            "mlkem768x25519plus.native.1rtt.100-65000-65000.{}",
            x25519.public_key
        );
        let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
        let client = ClientInstance::parse(&enc_str).unwrap().unwrap();

        let (c_io, s_io) = tokio::io::duplex(64 * 1024);
        let (mut c_stream, mut s_stream) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(client.handshake(c_io), server.handshake(s_io))
        })
        .await
        .expect("1-RTT handshake with ~65 KiB padding must not deadlock")
        .unwrap();

        let client_io = async {
            c_stream.write_all(b"ping-large-pad").await.unwrap();
            c_stream.flush().await.unwrap();
            let mut got = [0u8; 14];
            c_stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"pong-large-pad");
        };
        let server_io = async {
            let mut got = [0u8; 14];
            s_stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping-large-pad");
            s_stream.write_all(b"pong-large-pad").await.unwrap();
            s_stream.flush().await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(client_io, server_io)
        })
        .await
        .expect("post-handshake I/O with large padding must complete");
    }

    #[tokio::test]
    async fn zero_rtt_server_immediate_shutdown_flushes_server_random() {
        let x25519 = crate::cli::generate_x25519(None, false).unwrap();
        for mode in ["native", "random"] {
            let dec_str = format!(
                "mlkem768x25519plus.{mode}.600s.100-35-50.{}",
                x25519.private_key
            );
            let enc_str = format!(
                "mlkem768x25519plus.{mode}.0rtt.100-35-50.{}",
                x25519.public_key
            );
            let server = ServerInstance::parse(&dec_str).unwrap().unwrap();
            let client = ClientInstance::parse(&enc_str).unwrap().unwrap();

            // Round 1: 1-RTT to populate 0-RTT ticket.
            {
                let (c_io, s_io) = tokio::io::duplex(64 * 1024);
                let (mut c_stream, mut s_stream) =
                    tokio::try_join!(client.handshake(c_io), server.handshake(s_io)).unwrap();
                c_stream.write_all(b"init").await.unwrap();
                c_stream.flush().await.unwrap();
                let mut b = [0u8; 4];
                s_stream.read_exact(&mut b).await.unwrap();
            }

            // Round 2: 0-RTT where server shuts down immediately without writing payload.
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let srv = server.clone();
            let cli = client.clone();
            let client_task = async move {
                let mut c_stream = cli.handshake(c_io).await.unwrap();
                c_stream.write_all(b"0rtt-req").await.unwrap();
                c_stream.flush().await.unwrap();
                let mut got = Vec::new();
                // Must observe clean EOF (Ok(0)), not UnexpectedEof in WaitServerRandom.
                let n = c_stream.read_to_end(&mut got).await.unwrap();
                assert_eq!(n, 0);
                assert!(got.is_empty());
            };
            let server_task = async move {
                let mut s_stream = srv.handshake(s_io).await.unwrap();
                let mut req = [0u8; 8];
                s_stream.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"0rtt-req");
                // Immediate shutdown must flush 16-byte `server_random` from `pre_write`.
                s_stream.shutdown().await.unwrap();
            };
            tokio::join!(client_task, server_task);
        }
    }
}
