//! Server-side Encrypted Client Hello (ECH, draft-ietf-tls-esni) support.
//!
//! Implements:
//! - [`EchServerConfig`]: parsing `ECHConfigList` + X25519 private keys from
//!   base64, PEM, Xray-style binary key bundles, or files, with `config_id`
//!   lookup and `public_name` fallback.
//! - Parsing TLS `ClientHello` `encrypted_client_hello` (`0xfe0d`) outer
//!   extensions.
//! - RFC 9180 HPKE decryption (`DHKEM(X25519, HKDF-SHA256)` + `HKDF-SHA256` +
//!   `AES-128-GCM` / `ChaCha20Poly1305`) using `aws-lc-rs`.
//! - Reconstruction of `ClientHelloInner` (including `legacy_session_id`
//!   copying and `ech_outer_extensions` (`0xfd00`) expansion) with safe
//!   fallback to `ClientHelloOuter` on GREASE or unknown `config_id`.

use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use aws_lc_rs::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

/// ECH configuration version (draft-ietf-tls-esni-13+).
pub const ECH_VERSION: u16 = 0xfe0d;
/// TLS extension type for `encrypted_client_hello`.
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
/// TLS extension type for `ech_outer_extensions`.
pub const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;
/// TLS extension type for `server_name` (SNI).
pub const EXT_SERVER_NAME: u16 = 0x0000;

/// HPKE KEM ID: `DHKEM(X25519, HKDF-SHA256)`.
pub const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
/// HPKE KDF ID: `HKDF-SHA256`.
pub const KDF_HKDF_SHA256: u16 = 0x0001;
/// HPKE AEAD ID: `AES-128-GCM`.
pub const AEAD_AES_128_GCM: u16 = 0x0001;
/// HPKE AEAD ID: `ChaCha20Poly1305`.
pub const AEAD_CHACHA20_POLY1305: u16 = 0x0003;

/// Maximum plaintext payload length of a single TLS record (RFC 8446 §5.1).
pub const MAX_TLS_RECORD_PLAINTEXT: usize = 16_384;

const HPKE_MODE_BASE: u8 = 0x00;
const ECH_TYPE_OUTER: u8 = 0;
const ECH_TYPE_INNER: u8 = 1;
const ECH_INFO_PREFIX: &[u8] = b"tls ech\0";

/// HPKE symmetric cipher suite `(kdf_id, aead_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpkeCipherSuite {
    pub kdf_id: u16,
    pub aead_id: u16,
}

impl HpkeCipherSuite {
    pub const fn is_supported(&self) -> bool {
        self.kdf_id == KDF_HKDF_SHA256
            && matches!(self.aead_id, AEAD_AES_128_GCM | AEAD_CHACHA20_POLY1305)
    }
}

/// Parsed single `ECHConfig` entry.
#[derive(Debug, Clone)]
pub struct EchConfigEntry {
    pub version: u16,
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: Vec<u8>,
    pub cipher_suites: Vec<HpkeCipherSuite>,
    pub maximum_name_length: u8,
    pub public_name: String,
    pub extensions: Vec<u8>,
    /// Exact serialized `ECHConfig` bytes (including version and length prefix),
    /// used as the HPKE `info` suffix (`"tls ech\0" || raw_ech_config`).
    pub raw_ech_config: Vec<u8>,
}

/// Precomputed HPKE Base-mode key-schedule constants for a single cipher suite.
#[derive(Clone)]
struct PrecomputedHpkeSuite {
    suite_id: [u8; 10],
    /// Constant key-schedule context: `[HPKE_MODE_BASE (1) || psk_id_hash (32) || info_hash (32)]`.
    ks_context: [u8; 65],
}

impl PrecomputedHpkeSuite {
    fn new(suite: HpkeCipherSuite, info: &[u8]) -> Self {
        let suite_id = hpke_suite_id(suite);
        let psk_id_hash = labeled_extract(&suite_id, b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(&suite_id, b"", b"info_hash", info);
        let mut ks_context = [0u8; 65];
        ks_context[0] = HPKE_MODE_BASE;
        ks_context[1..33].copy_from_slice(&psk_id_hash);
        ks_context[33..65].copy_from_slice(&info_hash);
        Self {
            suite_id,
            ks_context,
        }
    }
}

/// An `ECHConfig` paired with its corresponding X25519 private key and
/// precomputed HPKE key-schedule state.
#[derive(Clone)]
pub struct EchKeyEntry {
    pub config: EchConfigEntry,
    private_key: Arc<PrivateKey>,
    public_key: [u8; 32],
    /// Precomputed HPKE `info` (`"tls ech\0" || raw_ech_config`).
    info: Vec<u8>,
    suite_aes128: PrecomputedHpkeSuite,
    suite_chacha20: PrecomputedHpkeSuite,
}

impl EchKeyEntry {
    fn new(config: EchConfigEntry, private_key: Arc<PrivateKey>, public_key: [u8; 32]) -> Self {
        let mut info = Vec::with_capacity(ECH_INFO_PREFIX.len() + config.raw_ech_config.len());
        info.extend_from_slice(ECH_INFO_PREFIX);
        info.extend_from_slice(&config.raw_ech_config);

        let suite_aes128 = PrecomputedHpkeSuite::new(
            HpkeCipherSuite {
                kdf_id: KDF_HKDF_SHA256,
                aead_id: AEAD_AES_128_GCM,
            },
            &info,
        );
        let suite_chacha20 = PrecomputedHpkeSuite::new(
            HpkeCipherSuite {
                kdf_id: KDF_HKDF_SHA256,
                aead_id: AEAD_CHACHA20_POLY1305,
            },
            &info,
        );

        Self {
            config,
            private_key,
            public_key,
            info,
            suite_aes128,
            suite_chacha20,
        }
    }

    /// Returns the precomputed HPKE `info` bytes (`"tls ech\0" || raw_ech_config`).
    pub fn hpke_info(&self) -> &[u8] {
        &self.info
    }

    fn precomputed_suite(&self, suite: HpkeCipherSuite) -> Option<&PrecomputedHpkeSuite> {
        if suite.kdf_id != KDF_HKDF_SHA256 {
            return None;
        }
        match suite.aead_id {
            AEAD_AES_128_GCM => Some(&self.suite_aes128),
            AEAD_CHACHA20_POLY1305 => Some(&self.suite_chacha20),
            _ => None,
        }
    }
}

impl std::fmt::Debug for EchKeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchKeyEntry")
            .field("config_id", &self.config.config_id)
            .field("public_name", &self.config.public_name)
            .field("kem_id", &self.config.kem_id)
            .finish_non_exhaustive()
    }
}

/// Server-side ECH configuration holding one or more `ECHConfig` + private key pairs.
#[derive(Debug, Clone)]
pub struct EchServerConfig {
    entries: Vec<EchKeyEntry>,
    public_name: String,
}

/// Parsed `encrypted_client_hello` (`0xfe0d`) outer extension payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchOuterPayload {
    pub cipher_suite: HpkeCipherSuite,
    pub config_id: u8,
    pub enc: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Reason ECH decryption fell back to `ClientHelloOuter`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchFallbackReason {
    /// No configured key matched `config_id` (common for GREASE or rotated keys).
    UnknownConfigId(u8),
    /// The advertised HPKE cipher suite is not supported by the matched config.
    UnsupportedCipherSuite(HpkeCipherSuite),
    /// HPKE `Decap` or AEAD `Open` failed (expected for GREASE ECH).
    DecryptionFailed,
    /// Decrypted `EncodedClientHelloInner` was malformed or violated ECH rules.
    InvalidInnerClientHello(String),
}

/// Result of inspecting and optionally decrypting a TLS `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EchDecryptOutcome {
    /// The `ClientHello` did not contain an `encrypted_client_hello` (`0xfe0d`) extension.
    NotEch,
    /// ECH decryption succeeded and `ClientHelloInner` was reconstructed.
    Decrypted {
        /// Reconstructed `ClientHelloInner` handshake message (`0x01` + 3-byte len + body).
        inner_client_hello: Vec<u8>,
        /// Reconstructed `ClientHelloInner` wrapped in one or more TLS 1.0/1.2
        /// handshake records (`0x16 0x03 0x01 ...`, each `<= 16,384` bytes).
        inner_tls_record: Vec<u8>,
        /// Extracted SNI from `ClientHelloInner`, if present.
        inner_sni: Option<String>,
        /// The `config_id` that decrypted the ECH payload.
        config_id: u8,
    },
    /// ECH was present, but decryption was not performed or failed (e.g. GREASE).
    /// The server should continue the handshake using `ClientHelloOuter` and `public_name`.
    FallbackToOuter {
        public_name: String,
        reason: EchFallbackReason,
    },
}

impl EchServerConfig {
    /// Builds an [`EchServerConfig`] from a serialized `ECHConfigList` and a raw 32-byte X25519 private key.
    ///
    /// Matches the private key's derived X25519 public key against the configs in `ech_config_list`.
    pub fn from_config_list_and_key(
        ech_config_list: &[u8],
        private_key_bytes: &[u8],
    ) -> Result<Self> {
        let sk = parse_x25519_private_key(private_key_bytes)?;
        let (priv_key, pk) = build_x25519_keypair(&sk)?;
        let configs = parse_ech_config_list(ech_config_list)?;
        ensure!(!configs.is_empty(), "ECHConfigList contains no entries");

        let mut entries = Vec::new();
        for cfg in configs {
            if cfg.kem_id == KEM_X25519_HKDF_SHA256 && cfg.public_key.as_slice() == pk.as_slice() {
                entries.push(EchKeyEntry::new(cfg, Arc::clone(&priv_key), pk));
            }
        }
        ensure!(
            !entries.is_empty(),
            "no ECHConfig in ECHConfigList matched the provided X25519 private key"
        );
        let public_name = entries[0].config.public_name.clone();
        Ok(Self {
            entries,
            public_name,
        })
    }

    /// Builds an [`EchServerConfig`] from base64-encoded `ECHConfigList` and base64-encoded private key.
    pub fn from_base64(ech_config_list_b64: &str, private_key_b64: &str) -> Result<Self> {
        let cfg_bytes = decode_base64_flexible(ech_config_list_b64)
            .context("invalid base64 in ECHConfigList")?;
        let key_bytes =
            decode_base64_flexible(private_key_b64).context("invalid base64 in ECH private key")?;
        Self::from_config_list_and_key(&cfg_bytes, &key_bytes)
    }

    /// Parses a combined `echServerKeys` string in any of the supported formats:
    /// 1. PEM containing `ECHCONFIG` (or `ECH CONFIG`) and `PRIVATE KEY` / `ECH PRIVATE KEY` blocks.
    /// 2. Base64-encoded Xray/Go `echServerKeys` binary bundle:
    ///    repeated `[u16 priv_len][priv_key][u16 cfg_len][ech_config]` entries.
    pub fn from_pem_or_base64(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        ensure!(!trimmed.is_empty(), "empty ECH server key configuration");

        if trimmed.contains("-----BEGIN ") {
            return Self::from_pem(trimmed);
        }

        let raw = decode_base64_flexible(trimmed).context("invalid base64 in echServerKeys")?;
        Self::from_binary_key_bundle(&raw)
    }

    /// Loads an [`EchServerConfig`] from a file containing PEM or base64 `echServerKeys`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("failed to read ECH key file: {}", path.as_ref().display()))?;
        Self::from_pem_or_base64(&content)
    }

    fn from_pem(pem_text: &str) -> Result<Self> {
        let blocks = pem::parse_many(pem_text).context("failed to parse ECH PEM")?;
        let mut keys: Vec<[u8; 32]> = Vec::new();
        let mut configs: Vec<EchConfigEntry> = Vec::new();

        for block in blocks {
            let tag = block.tag().to_ascii_uppercase();
            if tag.contains("PRIVATE KEY") {
                keys.push(parse_x25519_private_key(block.contents())?);
            } else if tag.contains("ECHCONFIG") || tag.contains("ECH CONFIG") {
                if let Ok(list) = parse_ech_config_list(block.contents()) {
                    configs.extend(list);
                } else {
                    configs.push(parse_single_ech_config(block.contents())?);
                }
            }
        }

        ensure!(!keys.is_empty(), "no private key block found in ECH PEM");
        ensure!(!configs.is_empty(), "no ECHCONFIG block found in ECH PEM");

        let mut entries = Vec::new();
        for sk in keys {
            let (priv_key, pk) = build_x25519_keypair(&sk)?;
            for cfg in &configs {
                if cfg.kem_id == KEM_X25519_HKDF_SHA256
                    && cfg.public_key.as_slice() == pk.as_slice()
                {
                    entries.push(EchKeyEntry::new(cfg.clone(), Arc::clone(&priv_key), pk));
                }
            }
        }
        ensure!(
            !entries.is_empty(),
            "no PEM private key matched any PEM ECHConfig"
        );
        let public_name = entries[0].config.public_name.clone();
        Ok(Self {
            entries,
            public_name,
        })
    }

    /// Parses Xray/Go-style binary `echServerKeys` bundle:
    /// repeated `[u16 priv_len][priv_bytes][u16 config_len][ech_config_bytes]`.
    pub fn from_binary_key_bundle(mut data: &[u8]) -> Result<Self> {
        let mut entries = Vec::new();
        while !data.is_empty() {
            let priv_bytes = read_u16_vec(&mut data).context("truncated ECH private key length")?;
            let cfg_bytes = read_u16_vec(&mut data).context("truncated ECHConfig length")?;
            let sk = parse_x25519_private_key(priv_bytes)?;
            let (priv_key, pk) = build_x25519_keypair(&sk)?;
            let cfg = parse_single_ech_config(cfg_bytes)?;
            ensure!(
                cfg.kem_id == KEM_X25519_HKDF_SHA256 && cfg.public_key.as_slice() == pk.as_slice(),
                "ECHConfig public key does not match bundled private key"
            );
            entries.push(EchKeyEntry::new(cfg, priv_key, pk));
        }
        ensure!(!entries.is_empty(), "empty ECH binary key bundle");
        let public_name = entries[0].config.public_name.clone();
        Ok(Self {
            entries,
            public_name,
        })
    }

    /// Looks up the first configured ECH key entry matching `config_id`.
    pub fn lookup_config(&self, config_id: u8) -> Option<&EchKeyEntry> {
        self.lookup_configs(config_id).next()
    }

    /// Returns an iterator over all configured ECH key entries matching `config_id`
    /// (draft-ietf-tls-esni-18 §7.1 allows multiple keys to share an 8-bit `config_id`).
    pub fn lookup_configs(&self, config_id: u8) -> impl Iterator<Item = &EchKeyEntry> {
        self.entries
            .iter()
            .filter(move |entry| entry.config.config_id == config_id)
    }

    /// Returns the fallback `public_name` advertised by this server configuration.
    pub fn public_name(&self) -> &str {
        &self.public_name
    }

    /// Returns all configured key entries.
    pub fn entries(&self) -> &[EchKeyEntry] {
        &self.entries
    }

    /// Serializes all configured `ECHConfig` entries into an `ECHConfigList`.
    pub fn ech_config_list_bytes(&self) -> Vec<u8> {
        let body_len: usize = self
            .entries
            .iter()
            .map(|e| e.config.raw_ech_config.len())
            .sum();
        let mut out = Vec::with_capacity(2 + body_len);
        out.extend_from_slice(&(body_len as u16).to_be_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.config.raw_ech_config);
        }
        out
    }

    /// Builds the TLS `EncryptedExtensions` `encrypted_client_hello` (`0xfe0d`) extension
    /// carrying `retry_configs` (`ECHConfigList`) per draft-ietf-tls-esni-18 §5 / §7.1.
    pub fn ech_retry_configs_extension(&self) -> Vec<u8> {
        let list = self.ech_config_list_bytes();
        let mut out = Vec::with_capacity(4 + list.len());
        out.extend_from_slice(&EXT_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
        out.extend_from_slice(&(list.len() as u16).to_be_bytes());
        out.extend_from_slice(&list);
        out
    }

    /// Processes a TLS record sequence (starting with `0x16`) or raw handshake message
    /// (starting with `0x01`) containing a `ClientHello`.
    ///
    /// - Returns [`EchDecryptOutcome::NotEch`] if no `0xfe0d` extension is present.
    /// - Returns [`EchDecryptOutcome::Decrypted`] with reconstructed `ClientHelloInner` on success.
    /// - Returns [`EchDecryptOutcome::FallbackToOuter`] on unknown `config_id`, unsupported suite,
    ///   or HPKE decryption failure (GREASE).
    /// - Returns `Err` on fatal protocol violations (`ech_type == inner` in outer ClientHello,
    ///   or invalid/malformed `EncodedClientHelloInner` after successful HPKE decryption).
    pub fn process_client_hello(&self, input: &[u8]) -> Result<EchDecryptOutcome> {
        let (hs, _) = extract_client_hello_handshake(input)?;
        self.process_client_hello_body(&hs[4..])
    }

    /// Processes a `ClientHello` and, on successful ECH decryption, also returns the
    /// stateful [`EchHpkeContext`] (at `seq == 1`) for decrypting a subsequent post-HRR
    /// `ClientHello2` with empty `enc`.
    pub fn process_client_hello_with_context(
        &self,
        input: &[u8],
    ) -> Result<(EchDecryptOutcome, Option<EchHpkeContext>)> {
        let (hs, _) = extract_client_hello_handshake(input)?;
        self.process_client_hello_body_with_context(&hs[4..])
    }

    /// Fast-path ECH decryption returning the reconstructed `ClientHelloInner`
    /// TLS handshake record(s) (`0x16 0x03 0x01 ...`, chunked to `<= 16,384` bytes each)
    /// along with the total outer input bytes consumed.
    ///
    /// - Returns `Ok(Some((inner_tls_records, outer_records_consumed)))` on successful ECH decryption.
    /// - Returns `Ok(None)` on `NotEch` or `FallbackToOuter` (unknown `config_id`, unsupported suite,
    ///   or HPKE open failure).
    /// - Returns `Err(...)` on framing errors, `ech_type == inner` in outer ClientHello, or fatal
    ///   post-decryption validation/reconstruction failure.
    pub fn process_client_hello_for_tls_records(
        &self,
        input: &[u8],
    ) -> Result<Option<(Vec<u8>, usize)>> {
        let (hs, consumed) = extract_client_hello_handshake(input)?;
        let ch_body = &hs[4..];
        match self.decrypt_outer_client_hello_body(ch_body)? {
            OuterDecryptStep::NotEch | OuterDecryptStep::Fallback { .. } => Ok(None),
            OuterDecryptStep::Decrypted {
                outer,
                plaintext,
                plaintext_len,
                ..
            } => {
                let (_, inner_tls_records, _) = reconstruct_client_hello_inner_record(
                    &plaintext.as_slice()[..plaintext_len],
                    &outer,
                    false,
                    false,
                )?;
                Ok(Some((inner_tls_records, consumed)))
            }
        }
    }

    /// Backwards-compatible wrapper over [`Self::process_client_hello_for_tls_records`]
    /// returning only the reconstructed `ClientHelloInner` TLS record bytes.
    pub fn process_client_hello_for_tls_record(&self, input: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .process_client_hello_for_tls_records(input)?
            .map(|(records, _)| records))
    }

    /// Processes a raw `ClientHello` body (starting at `legacy_version`, without the 4-byte
    /// handshake header).
    pub fn process_client_hello_body(&self, ch_body: &[u8]) -> Result<EchDecryptOutcome> {
        Ok(self.process_client_hello_body_with_context(ch_body)?.0)
    }

    /// Processes a raw `ClientHello` body and returns the stateful [`EchHpkeContext`]
    /// alongside [`EchDecryptOutcome::Decrypted`].
    pub fn process_client_hello_body_with_context(
        &self,
        ch_body: &[u8],
    ) -> Result<(EchDecryptOutcome, Option<EchHpkeContext>)> {
        match self.decrypt_outer_client_hello_body(ch_body)? {
            OuterDecryptStep::NotEch => Ok((EchDecryptOutcome::NotEch, None)),
            OuterDecryptStep::Fallback {
                public_name,
                reason,
            } => Ok((
                EchDecryptOutcome::FallbackToOuter {
                    public_name,
                    reason,
                },
                None,
            )),
            OuterDecryptStep::Decrypted {
                outer,
                plaintext,
                plaintext_len,
                config_id,
                ctx,
            } => {
                let (inner_client_hello, inner_tls_record, inner_sni) =
                    reconstruct_client_hello_inner_record(
                        &plaintext.as_slice()[..plaintext_len],
                        &outer,
                        true,
                        true,
                    )?;
                Ok((
                    EchDecryptOutcome::Decrypted {
                        inner_client_hello: inner_client_hello
                            .expect("inner_client_hello requested"),
                        inner_tls_record,
                        inner_sni,
                        config_id,
                    },
                    Some(ctx),
                ))
            }
        }
    }

    /// Decrypts a post-HelloRetryRequest `ClientHello2` (TLS record(s) or raw handshake
    /// message) using the existing stateful [`EchHpkeContext`] at `seq >= 1` with empty `enc`.
    pub fn process_hrr_client_hello(
        &self,
        input: &[u8],
        ctx: &mut EchHpkeContext,
    ) -> Result<EchDecryptOutcome> {
        let (hs, _) = extract_client_hello_handshake(input)?;
        self.process_hrr_client_hello_body(&hs[4..], ctx)
    }

    /// Decrypts a post-HelloRetryRequest `ClientHello2` body using the existing stateful
    /// [`EchHpkeContext`] (requiring empty `enc`, matching `config_id` and `cipher_suite`).
    pub fn process_hrr_client_hello_body(
        &self,
        ch_body: &[u8],
        ctx: &mut EchHpkeContext,
    ) -> Result<EchDecryptOutcome> {
        let outer = parse_client_hello_header(ch_body)?;
        let Some((ech_ext_data, ech_data_offset)) =
            scan_outer_extensions_for_ech(ch_body, outer.extensions_raw)?
        else {
            bail!("missing encrypted_client_hello extension in post-HRR ClientHello");
        };
        let Some(outer_ech) = parse_ech_outer_extension_borrowed(ech_ext_data)? else {
            bail!("received ECH inner extension in outer post-HRR ClientHello");
        };
        ensure!(
            outer_ech.enc.is_empty(),
            "post-HRR ECH ClientHello must have empty enc, got {} bytes",
            outer_ech.enc.len()
        );
        ensure!(
            outer_ech.config_id == ctx.config_id(),
            "post-HRR ECH config_id mismatch: expected {}, got {}",
            ctx.config_id(),
            outer_ech.config_id
        );
        ensure!(
            outer_ech.cipher_suite == ctx.cipher_suite(),
            "post-HRR ECH cipher_suite mismatch"
        );

        let aad = build_client_hello_outer_aad_buf(ch_body, ech_data_offset, ech_ext_data.len())?;
        let mut pt_buf = SmallBuf::from_slice(outer_ech.payload);
        let pt_len = ctx.open_in_place(aad.as_slice(), pt_buf.as_mut_slice())?;
        let (inner_client_hello, inner_tls_record, inner_sni) =
            reconstruct_client_hello_inner_record(
                &pt_buf.as_slice()[..pt_len],
                &outer,
                true,
                true,
            )?;
        Ok(EchDecryptOutcome::Decrypted {
            inner_client_hello: inner_client_hello.expect("inner_client_hello requested"),
            inner_tls_record,
            inner_sni,
            config_id: outer_ech.config_id,
        })
    }

    fn decrypt_outer_client_hello_body<'a>(
        &self,
        ch_body: &'a [u8],
    ) -> Result<OuterDecryptStep<'a>> {
        // Zero-allocation fast scan for extension 0xfe0d before any heap work.
        let outer = parse_client_hello_header(ch_body)?;
        let Some((ech_ext_data, ech_data_offset)) =
            scan_outer_extensions_for_ech(ch_body, outer.extensions_raw)?
        else {
            return Ok(OuterDecryptStep::NotEch);
        };

        let Some(outer_ech) = parse_ech_outer_extension_borrowed(ech_ext_data)? else {
            // draft-ietf-tls-esni-18 §7.1: receiving `ech_type == inner` in ClientHelloOuter
            // is a fatal illegal_parameter error.
            bail!("received ECH inner extension in outer ClientHello");
        };

        let mut matched_any_id = false;
        let mut matched_any_suite = false;
        let mut fallback_public_name: Option<&str> = None;
        let mut aad_buf: Option<SmallBuf> = None;

        for entry in self.lookup_configs(outer_ech.config_id) {
            matched_any_id = true;
            if fallback_public_name.is_none() {
                fallback_public_name = Some(entry.config.public_name.as_str());
            }
            if !entry.config.cipher_suites.contains(&outer_ech.cipher_suite)
                || entry.precomputed_suite(outer_ech.cipher_suite).is_none()
            {
                continue;
            }
            matched_any_suite = true;

            let aad = match aad_buf.as_ref() {
                Some(buf) => buf,
                None => {
                    let built = build_client_hello_outer_aad_buf(
                        ch_body,
                        ech_data_offset,
                        ech_ext_data.len(),
                    )?;
                    aad_buf.insert(built)
                }
            };

            let Ok(mut ctx) =
                EchHpkeContext::setup_base_r(entry, outer_ech.cipher_suite, outer_ech.enc)
            else {
                continue;
            };
            let mut pt_buf = SmallBuf::from_slice(outer_ech.payload);
            if let Ok(pt_len) = ctx.open_in_place(aad.as_slice(), pt_buf.as_mut_slice()) {
                return Ok(OuterDecryptStep::Decrypted {
                    outer,
                    plaintext: pt_buf,
                    plaintext_len: pt_len,
                    config_id: outer_ech.config_id,
                    ctx,
                });
            }
        }

        let public_name = fallback_public_name
            .unwrap_or(self.public_name.as_str())
            .to_owned();
        let reason = if !matched_any_id {
            EchFallbackReason::UnknownConfigId(outer_ech.config_id)
        } else if !matched_any_suite {
            EchFallbackReason::UnsupportedCipherSuite(outer_ech.cipher_suite)
        } else {
            EchFallbackReason::DecryptionFailed
        };
        Ok(OuterDecryptStep::Fallback {
            public_name,
            reason,
        })
    }
}

enum OuterDecryptStep<'a> {
    NotEch,
    Fallback {
        public_name: String,
        reason: EchFallbackReason,
    },
    Decrypted {
        outer: ClientHelloHeader<'a>,
        plaintext: SmallBuf,
        plaintext_len: usize,
        config_id: u8,
        ctx: EchHpkeContext,
    },
}

/// Parses an `ECHConfigList` (`u16 length` followed by one or more `ECHConfig` entries).
pub fn parse_ech_config_list(mut data: &[u8]) -> Result<Vec<EchConfigEntry>> {
    let mut list_bytes = read_u16_vec(&mut data).context("truncated ECHConfigList")?;
    ensure!(data.is_empty(), "trailing bytes after ECHConfigList");
    let mut configs = Vec::new();
    while !list_bytes.is_empty() {
        ensure!(list_bytes.len() >= 4, "truncated ECHConfig header");
        let len = u16::from_be_bytes([list_bytes[2], list_bytes[3]]) as usize;
        let total = 4 + len;
        ensure!(list_bytes.len() >= total, "truncated ECHConfig body");
        let raw = &list_bytes[..total];
        list_bytes = &list_bytes[total..];
        let version = u16::from_be_bytes([raw[0], raw[1]]);
        if version == ECH_VERSION {
            configs.push(parse_single_ech_config(raw)?);
        }
    }
    Ok(configs)
}

/// Parses a single `ECHConfig` (`version: u16`, `length: u16`, `contents`).
pub fn parse_single_ech_config(raw: &[u8]) -> Result<EchConfigEntry> {
    ensure!(raw.len() >= 4, "ECHConfig too short");
    let version = u16::from_be_bytes([raw[0], raw[1]]);
    ensure!(
        version == ECH_VERSION,
        "unsupported ECHConfig version: 0x{version:04x}"
    );
    let length = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    ensure!(
        raw.len() == 4 + length,
        "ECHConfig length mismatch: header={length}, actual={}",
        raw.len() - 4
    );

    let mut cur = &raw[4..];
    let config_id = read_u8(&mut cur).context("missing ECH config_id")?;
    let kem_id = read_u16(&mut cur).context("missing ECH kem_id")?;
    let public_key = read_u16_vec(&mut cur)
        .context("missing ECH public_key")?
        .to_vec();
    let mut suites_bytes = read_u16_vec(&mut cur).context("missing ECH cipher_suites")?;
    ensure!(
        !suites_bytes.is_empty() && suites_bytes.len() % 4 == 0,
        "invalid ECH cipher_suites length"
    );
    let mut cipher_suites = Vec::with_capacity(suites_bytes.len() / 4);
    while !suites_bytes.is_empty() {
        let kdf_id = read_u16(&mut suites_bytes)?;
        let aead_id = read_u16(&mut suites_bytes)?;
        cipher_suites.push(HpkeCipherSuite { kdf_id, aead_id });
    }
    let maximum_name_length = read_u8(&mut cur).context("missing ECH maximum_name_length")?;
    let public_name_bytes = read_u8_vec(&mut cur).context("missing ECH public_name")?;
    let public_name = std::str::from_utf8(public_name_bytes)
        .context("non-UTF8 ECH public_name")?
        .to_owned();
    ensure!(!public_name.is_empty(), "empty ECH public_name");
    let extensions = read_u16_vec(&mut cur)
        .context("missing ECH extensions")?
        .to_vec();
    ensure!(cur.is_empty(), "trailing bytes in ECHConfig contents");

    Ok(EchConfigEntry {
        version,
        config_id,
        kem_id,
        public_key,
        cipher_suites,
        maximum_name_length,
        public_name,
        extensions,
        raw_ech_config: raw.to_vec(),
    })
}

struct EchOuterPayloadRef<'a> {
    cipher_suite: HpkeCipherSuite,
    config_id: u8,
    enc: &'a [u8],
    payload: &'a [u8],
}

fn parse_ech_outer_extension_borrowed(mut data: &[u8]) -> Result<Option<EchOuterPayloadRef<'_>>> {
    let ech_type = read_u8(&mut data).context("empty encrypted_client_hello extension")?;
    match ech_type {
        ECH_TYPE_INNER => {
            ensure!(
                data.is_empty(),
                "non-empty encrypted_client_hello inner extension"
            );
            Ok(None)
        }
        ECH_TYPE_OUTER => {
            let kdf_id = read_u16(&mut data).context("missing ECH kdf_id")?;
            let aead_id = read_u16(&mut data).context("missing ECH aead_id")?;
            let config_id = read_u8(&mut data).context("missing ECH config_id")?;
            let enc = read_u16_vec(&mut data).context("missing ECH enc")?;
            let payload = read_u16_vec(&mut data).context("missing ECH payload")?;
            ensure!(data.is_empty(), "trailing bytes in ECH outer extension");
            Ok(Some(EchOuterPayloadRef {
                cipher_suite: HpkeCipherSuite { kdf_id, aead_id },
                config_id,
                enc,
                payload,
            }))
        }
        other => bail!("unknown ECHClientHello type: {other}"),
    }
}

/// Parses the value of TLS extension `0xfe0d` (`encrypted_client_hello`).
///
/// Returns `Ok(Some(EchOuterPayload))` for `ech_type == outer (0)`,
/// or `Ok(None)` for `ech_type == inner (1)`.
pub fn parse_ech_outer_extension(data: &[u8]) -> Result<Option<EchOuterPayload>> {
    Ok(
        parse_ech_outer_extension_borrowed(data)?.map(|p| EchOuterPayload {
            cipher_suite: p.cipher_suite,
            config_id: p.config_id,
            enc: p.enc.to_vec(),
            payload: p.payload.to_vec(),
        }),
    )
}

// ---------------------------------------------------------------------------
// RFC 9180 HPKE (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM / ChaCha20Poly1305)
// ---------------------------------------------------------------------------

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    const ZERO_SALT: [u8; 32] = [0u8; 32];
    let key = hmac::Key::new(
        hmac::HMAC_SHA256,
        if salt.is_empty() { &ZERO_SALT } else { salt },
    );
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"HPKE-v1");
    ctx.update(suite_id);
    ctx.update(label);
    ctx.update(ikm);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn labeled_expand_with_key_into(
    suite_id: &[u8],
    key: &hmac::Key,
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let len = out.len();
    ensure!(len <= 255 * 32, "HKDF-Expand output length too large");
    let len_u16 = u16::try_from(len).context("HPKE LabeledExpand length overflow")?;
    let len_bytes = len_u16.to_be_bytes();

    let mut written = 0usize;
    let mut prev_buf = [0u8; 32];
    let mut has_prev = false;
    let mut counter: u8 = 1;
    while written < len {
        let mut ctx = hmac::Context::with_key(key);
        if has_prev {
            ctx.update(&prev_buf);
        }
        ctx.update(&len_bytes);
        ctx.update(b"HPKE-v1");
        ctx.update(suite_id);
        ctx.update(label);
        ctx.update(info);
        ctx.update(&[counter]);
        let tag = ctx.sign();
        prev_buf.copy_from_slice(tag.as_ref());
        has_prev = true;
        let take = (len - written).min(32);
        out[written..written + take].copy_from_slice(&prev_buf[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

fn labeled_expand_into(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    labeled_expand_with_key_into(suite_id, &key, label, info, out)
}

fn kem_suite_id() -> [u8; 5] {
    let mut id = [0u8; 5];
    id[..3].copy_from_slice(b"KEM");
    id[3..5].copy_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
    id
}

fn hpke_suite_id(suite: HpkeCipherSuite) -> [u8; 10] {
    let mut id = [0u8; 10];
    id[..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
    id[6..8].copy_from_slice(&suite.kdf_id.to_be_bytes());
    id[8..10].copy_from_slice(&suite.aead_id.to_be_bytes());
    id
}

fn dhkem_x25519_decap_with_key(
    priv_key: &PrivateKey,
    pk_r: &[u8; 32],
    enc: &[u8],
) -> Result<[u8; 32]> {
    ensure!(enc.len() == 32, "invalid X25519 enc length: {}", enc.len());
    let peer_pub = UnparsedPublicKey::new(&X25519, enc);
    let suite_id = kem_suite_id();
    let eae_prk = agreement::agree(priv_key, &peer_pub, (), |shared| {
        Ok(labeled_extract(&suite_id, b"", b"eae_prk", shared))
    })
    .map_err(|_| anyhow::anyhow!("X25519 key agreement failed"))?;

    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(enc);
    kem_context[32..].copy_from_slice(pk_r);

    let mut out = [0u8; 32];
    labeled_expand_into(
        &suite_id,
        &eae_prk,
        b"shared_secret",
        &kem_context,
        &mut out,
    )?;
    Ok(out)
}

fn hpke_key_schedule_with_context(
    suite: HpkeCipherSuite,
    precomputed: &PrecomputedHpkeSuite,
    shared_secret: &[u8; 32],
) -> Result<([u8; 32], usize, [u8; 12])> {
    let key_len = match suite.aead_id {
        AEAD_AES_128_GCM => 16,
        AEAD_CHACHA20_POLY1305 => 32,
        other => bail!("unsupported HPKE AEAD: 0x{other:04x}"),
    };
    let secret = labeled_extract(&precomputed.suite_id, shared_secret, b"secret", b"");
    let secret_key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let mut key = [0u8; 32];
    labeled_expand_with_key_into(
        &precomputed.suite_id,
        &secret_key,
        b"key",
        &precomputed.ks_context,
        &mut key[..key_len],
    )?;
    let mut nonce = [0u8; 12];
    labeled_expand_with_key_into(
        &precomputed.suite_id,
        &secret_key,
        b"base_nonce",
        &precomputed.ks_context,
        &mut nonce,
    )?;
    Ok((key, key_len, nonce))
}

#[cfg(test)]
fn hpke_key_schedule_base(
    suite: HpkeCipherSuite,
    shared_secret: &[u8; 32],
    info: &[u8],
) -> Result<([u8; 32], usize, [u8; 12])> {
    ensure!(suite.is_supported(), "unsupported HPKE cipher suite");
    let precomputed = PrecomputedHpkeSuite::new(suite, info);
    hpke_key_schedule_with_context(suite, &precomputed, shared_secret)
}

/// Stateful RFC 9180 HPKE Base-mode receiver context supporting multi-message
/// ECH decryption (`seq = 0` for initial `ClientHello1` with 32-byte `enc`,
/// `seq = 1` for post-HRR `ClientHello2` with empty `enc` where
/// `nonce = base_nonce XOR seq_be_12`).
pub struct EchHpkeContext {
    key: LessSafeKey,
    base_nonce: [u8; 12],
    seq: u64,
    cipher_suite: HpkeCipherSuite,
    config_id: u8,
}

impl std::fmt::Debug for EchHpkeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EchHpkeContext")
            .field("seq", &self.seq)
            .field("cipher_suite", &self.cipher_suite)
            .field("config_id", &self.config_id)
            .finish_non_exhaustive()
    }
}

fn compute_hpke_nonce(base_nonce: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

impl EchHpkeContext {
    fn setup_base_r_internal(
        priv_key: &PrivateKey,
        pk_r: &[u8; 32],
        suite: HpkeCipherSuite,
        precomputed: &PrecomputedHpkeSuite,
        enc: &[u8],
        config_id: u8,
    ) -> Result<Self> {
        let shared_secret = dhkem_x25519_decap_with_key(priv_key, pk_r, enc)?;
        let (key_buf, key_len, base_nonce) =
            hpke_key_schedule_with_context(suite, precomputed, &shared_secret)?;
        let alg = match suite.aead_id {
            AEAD_AES_128_GCM => &AES_128_GCM,
            AEAD_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
            other => bail!("unsupported HPKE AEAD: 0x{other:04x}"),
        };
        let unbound = UnboundKey::new(alg, &key_buf[..key_len])
            .map_err(|_| anyhow::anyhow!("failed to initialize HPKE AEAD key"))?;
        Ok(Self {
            key: LessSafeKey::new(unbound),
            base_nonce,
            seq: 0,
            cipher_suite: suite,
            config_id,
        })
    }

    /// Initializes a stateful HPKE Base-mode receiver context from a configured [`EchKeyEntry`].
    pub fn setup_base_r(entry: &EchKeyEntry, suite: HpkeCipherSuite, enc: &[u8]) -> Result<Self> {
        ensure!(
            entry.config.cipher_suites.contains(&suite),
            "unsupported HPKE cipher suite for ECH config_id {}",
            entry.config.config_id
        );
        let precomputed = entry
            .precomputed_suite(suite)
            .context("unsupported HPKE cipher suite")?;
        Self::setup_base_r_internal(
            &entry.private_key,
            &entry.public_key,
            suite,
            precomputed,
            enc,
            entry.config.config_id,
        )
    }

    /// Initializes a stateful HPKE Base-mode receiver context directly from raw X25519 key bytes
    /// and HPKE `info`.
    pub fn setup_base_r_raw(
        sk_r: &[u8; 32],
        pk_r: &[u8; 32],
        suite: HpkeCipherSuite,
        enc: &[u8],
        info: &[u8],
        config_id: u8,
    ) -> Result<Self> {
        ensure!(suite.is_supported(), "unsupported HPKE cipher suite");
        let priv_key = PrivateKey::from_private_key(&X25519, sk_r)
            .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
        let precomputed = PrecomputedHpkeSuite::new(suite, info);
        Self::setup_base_r_internal(&priv_key, pk_r, suite, &precomputed, enc, config_id)
    }

    /// Decrypts a ciphertext in-place at the current sequence number
    /// (`nonce = base_nonce XOR seq_be_12`), incrementing `seq` only on success
    /// per RFC 9180 §5.2.
    pub fn open_in_place(&mut self, aad: &[u8], in_out: &mut [u8]) -> Result<usize> {
        let next_seq = self
            .seq
            .checked_add(1)
            .context("HPKE sequence number overflow")?;
        let nonce_bytes = compute_hpke_nonce(&self.base_nonce, self.seq);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let plaintext = self
            .key
            .open_in_place(nonce, Aad::from(aad), in_out)
            .map_err(|_| anyhow::anyhow!("HPKE AEAD decryption failed"))?;
        let pt_len = plaintext.len();
        self.seq = next_seq;
        Ok(pt_len)
    }

    /// Decrypts a ciphertext into a newly allocated plaintext buffer, incrementing `seq` on success.
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        let pt_len = self.open_in_place(aad, &mut buf)?;
        buf.truncate(pt_len);
        Ok(buf)
    }

    /// Returns the next HPKE AEAD sequence number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Returns the HPKE cipher suite bound to this context.
    pub fn cipher_suite(&self) -> HpkeCipherSuite {
        self.cipher_suite
    }

    /// Returns the ECH `config_id` bound to this context.
    pub fn config_id(&self) -> u8 {
        self.config_id
    }
}

/// Single-shot HPKE Base-mode decryption (`OpenBase` at sequence number 0).
pub fn hpke_open_single_shot(
    sk_r: &[u8; 32],
    pk_r: &[u8; 32],
    suite: HpkeCipherSuite,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let mut ctx = EchHpkeContext::setup_base_r_raw(sk_r, pk_r, suite, enc, info, 0)?;
    ctx.open(aad, ciphertext)
}

// ---------------------------------------------------------------------------
// draft-ietf-tls-esni-18 §7.2 accept_confirmation derivation
// ---------------------------------------------------------------------------

/// TLS 1.3 handshake transcript hash algorithm for ECH `accept_confirmation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchTranscriptHash {
    Sha256,
    Sha384,
}

fn compute_ech_confirmation(
    client_hello_inner_random: &[u8; 32],
    label: &[u8],
    transcript_hash: &[u8],
    hash_alg: EchTranscriptHash,
) -> Result<[u8; 8]> {
    const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";
    let (hmac_alg, hash_len) = match hash_alg {
        EchTranscriptHash::Sha256 => (hmac::HMAC_SHA256, 32usize),
        EchTranscriptHash::Sha384 => (hmac::HMAC_SHA384, 48usize),
    };
    ensure!(
        transcript_hash.len() == hash_len,
        "invalid ECH transcript hash length: expected {hash_len}, got {}",
        transcript_hash.len()
    );
    let full_label_len = TLS13_LABEL_PREFIX.len() + label.len();
    ensure!(full_label_len <= 255, "TLS 1.3 HKDF label too long");

    // HKDF-Extract(0, ClientHelloInner.random)
    let zero_salt = [0u8; 48];
    let extract_key = hmac::Key::new(hmac_alg, &zero_salt[..hash_len]);
    let prk = hmac::sign(&extract_key, client_hello_inner_random);

    // HKDF-Expand-Label(prk, label, transcript_hash, 8)
    let expand_key = hmac::Key::new(hmac_alg, prk.as_ref());
    let mut ctx = hmac::Context::with_key(&expand_key);
    ctx.update(&8u16.to_be_bytes());
    ctx.update(&[full_label_len as u8]);
    ctx.update(TLS13_LABEL_PREFIX);
    ctx.update(label);
    ctx.update(&[transcript_hash.len() as u8]);
    ctx.update(transcript_hash);
    ctx.update(&[1u8]);
    let tag = ctx.sign();

    let mut out = [0u8; 8];
    out.copy_from_slice(&tag.as_ref()[..8]);
    Ok(out)
}

/// Computes the 8-byte `ServerHello.random[24..32]` ECH `accept_confirmation`
/// value per draft-ietf-tls-esni-18 §7.2:
/// `HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random), "ech accept confirmation", transcript_hash, 8)`.
pub fn compute_accept_confirmation(
    client_hello_inner_random: &[u8; 32],
    transcript_hash: &[u8],
    hash_alg: EchTranscriptHash,
) -> Result<[u8; 8]> {
    compute_ech_confirmation(
        client_hello_inner_random,
        b"ech accept confirmation",
        transcript_hash,
        hash_alg,
    )
}

/// Computes the 8-byte HelloRetryRequest `encrypted_client_hello` (`0xfe0d`)
/// `accept_confirmation` value per draft-ietf-tls-esni-18 §7.2.1:
/// `HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random), "hrr ech accept confirmation", transcript_hash, 8)`.
pub fn compute_hrr_accept_confirmation(
    client_hello_inner_random: &[u8; 32],
    transcript_hash: &[u8],
    hash_alg: EchTranscriptHash,
) -> Result<[u8; 8]> {
    compute_ech_confirmation(
        client_hello_inner_random,
        b"hrr ech accept confirmation",
        transcript_hash,
        hash_alg,
    )
}

// ---------------------------------------------------------------------------
// TLS ClientHello parsing & ClientHelloInner reconstruction
// ---------------------------------------------------------------------------

/// Stack-backed byte buffer for sync ECH hot paths (AAD & AEAD decryption),
/// falling back to heap allocation only for unusually large (> 2 KiB) messages.
enum SmallBuf {
    Stack([u8; 2048], usize),
    Heap(Vec<u8>),
}

impl SmallBuf {
    fn from_slice(src: &[u8]) -> Self {
        if src.len() <= 2048 {
            let mut arr = [0u8; 2048];
            arr[..src.len()].copy_from_slice(src);
            Self::Stack(arr, src.len())
        } else {
            Self::Heap(src.to_vec())
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack(arr, len) => &arr[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Stack(arr, len) => &mut arr[..*len],
            Self::Heap(vec) => vec.as_mut_slice(),
        }
    }
}

/// Inline set of up to 32 `u16` extension types with heap overflow fallback.
struct SmallU16Set {
    inline: [u16; 32],
    len: usize,
    overflow: Option<Vec<u16>>,
}

impl SmallU16Set {
    fn new() -> Self {
        Self {
            inline: [0; 32],
            len: 0,
            overflow: None,
        }
    }

    /// Inserts `val`, returning `true` if it was not already present.
    fn insert(&mut self, val: u16) -> bool {
        if self.inline[..self.len].contains(&val) {
            return false;
        }
        if let Some(ref mut vec) = self.overflow {
            if vec.contains(&val) {
                return false;
            }
            vec.push(val);
            return true;
        }
        if self.len < self.inline.len() {
            self.inline[self.len] = val;
            self.len += 1;
        } else {
            let mut vec = Vec::with_capacity(16);
            vec.push(val);
            self.overflow = Some(vec);
        }
        true
    }
}

/// Inline list of up to 32 TLS extensions `(type, data)` with heap overflow fallback.
struct SmallExtList<'a> {
    inline: [(u16, &'a [u8]); 32],
    len: usize,
    overflow: Option<Vec<(u16, &'a [u8])>>,
}

impl<'a> SmallExtList<'a> {
    fn new() -> Self {
        Self {
            inline: [(0, &[]); 32],
            len: 0,
            overflow: None,
        }
    }

    fn push(&mut self, ext: (u16, &'a [u8])) {
        if self.len < self.inline.len() {
            self.inline[self.len] = ext;
            self.len += 1;
        } else {
            self.overflow
                .get_or_insert_with(|| Vec::with_capacity(16))
                .push(ext);
        }
    }

    fn iter(&self) -> impl Iterator<Item = &(u16, &'a [u8])> {
        self.inline[..self.len]
            .iter()
            .chain(self.overflow.iter().flat_map(|v| v.iter()))
    }
}

/// Zero-allocation parsed view of a TLS `ClientHello` body.
struct ClientHelloHeader<'a> {
    legacy_version: [u8; 2],
    random: &'a [u8],
    legacy_session_id: &'a [u8],
    cipher_suites: &'a [u8],
    legacy_compression_methods: &'a [u8],
    extensions_raw: Option<&'a [u8]>,
    consumed_len: usize,
}

#[cfg(test)]
struct ParsedExtension<'a> {
    ext_type: u16,
    data: &'a [u8],
}

#[cfg(test)]
struct ParsedClientHello<'a> {
    legacy_session_id: &'a [u8],
    extensions: Vec<ParsedExtension<'a>>,
}

/// Inspects a buffered TCP prefix for a complete TLS `ClientHello` carried across one or more
/// contiguous `0x16` TLS Handshake records.
///
/// - Returns `Ok(None)` if `input` is empty or has a valid `0x16` TLS Handshake record prefix
///   whose `ClientHello` handshake message is not yet completely buffered across contiguous
///   `0x16` records.
/// - Returns `Ok(Some(total_record_bytes))` once all contiguous `0x16` TLS records covering the
///   full `0x01` `ClientHello` handshake message are present (rejecting `rec_len == 0 || rec_len > 16_384`).
/// - Returns `Err(...)` if any record header is invalid (not `0x16`, legacy version
///   `bytes[1] != 0x03 || bytes[2] > 0x04`, `rec_len == 0 || rec_len > 16_384`, or first
///   handshake byte `!= 0x01`).
pub fn outer_client_hello_record_len(input: &[u8]) -> Result<Option<usize>> {
    if input.is_empty() {
        return Ok(None);
    }

    let mut pos = 0usize;
    let mut hs_header = [0u8; 4];
    let mut hs_header_len = 0usize;
    let mut total_hs_bytes = 0usize;

    loop {
        let rem = &input[pos..];
        if rem.is_empty() {
            return Ok(None);
        }
        ensure!(
            rem[0] == 0x16,
            "expected TLS Handshake record (0x16), got 0x{:02x}",
            rem[0]
        );
        if rem.len() >= 2 {
            ensure!(
                rem[1] == 0x03,
                "invalid TLS record legacy version major: 0x{:02x}",
                rem[1]
            );
        }
        if rem.len() >= 3 {
            ensure!(
                rem[2] <= 0x04,
                "invalid TLS record legacy version minor: 0x{:02x}",
                rem[2]
            );
        }
        if rem.len() < 5 {
            return Ok(None);
        }

        let rec_len = u16::from_be_bytes([rem[3], rem[4]]) as usize;
        ensure!(
            rec_len > 0 && rec_len <= MAX_TLS_RECORD_PLAINTEXT,
            "invalid TLS handshake record length: {rec_len}"
        );

        let avail = rem.len() - 5;
        if hs_header_len == 0 && avail >= 1 {
            ensure!(
                rem[5] == 0x01,
                "expected TLS ClientHello handshake type (0x01), got 0x{:02x}",
                rem[5]
            );
        }
        if avail < rec_len {
            return Ok(None);
        }

        let payload = &rem[5..5 + rec_len];
        if hs_header_len < 4 {
            let need = (4 - hs_header_len).min(payload.len());
            hs_header[hs_header_len..hs_header_len + need].copy_from_slice(&payload[..need]);
            hs_header_len += need;
            ensure!(
                hs_header[0] == 0x01,
                "expected TLS ClientHello handshake type (0x01), got 0x{:02x}",
                hs_header[0]
            );
        }

        pos += 5 + rec_len;
        total_hs_bytes += rec_len;

        if hs_header_len == 4 {
            let msg_len = ((hs_header[1] as usize) << 16)
                | ((hs_header[2] as usize) << 8)
                | (hs_header[3] as usize);
            let expected_hs_len = 4 + msg_len;
            if total_hs_bytes >= expected_hs_len {
                return Ok(Some(pos));
            }
        }
    }
}

fn extract_client_hello_handshake(input: &[u8]) -> Result<(Cow<'_, [u8]>, usize)> {
    ensure!(!input.is_empty(), "empty ClientHello input");
    if input[0] == 0x16 {
        ensure!(input.len() >= 5, "truncated TLS record header");
        ensure!(
            input[1] == 0x03 && input[2] <= 0x04,
            "invalid TLS record legacy version: 0x{:02x}{:02x}",
            input[1],
            input[2]
        );
        let rec_len = u16::from_be_bytes([input[3], input[4]]) as usize;
        ensure!(
            rec_len > 0 && rec_len <= MAX_TLS_RECORD_PLAINTEXT,
            "invalid TLS handshake record length: {rec_len}"
        );
        ensure!(
            input.len() >= 5 + rec_len,
            "truncated TLS handshake record payload"
        );
        let first_payload = &input[5..5 + rec_len];
        ensure!(
            first_payload[0] == 0x01,
            "expected TLS ClientHello handshake message"
        );

        // Zero-copy fast path: entire ClientHello fits in the first TLS record.
        if first_payload.len() >= 4 {
            let msg_len = ((first_payload[1] as usize) << 16)
                | ((first_payload[2] as usize) << 8)
                | (first_payload[3] as usize);
            let expected_hs_len = 4 + msg_len;
            if first_payload.len() >= expected_hs_len {
                return Ok((
                    Cow::Borrowed(&first_payload[..expected_hs_len]),
                    5 + rec_len,
                ));
            }
        }

        // Multi-record reassembly across contiguous 0x16 TLS Handshake records.
        let mut hs = Vec::with_capacity(rec_len * 2);
        hs.extend_from_slice(first_payload);
        let mut pos = 5 + rec_len;
        loop {
            if hs.len() >= 4 {
                let msg_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
                let expected_hs_len = 4 + msg_len;
                if hs.len() >= expected_hs_len {
                    hs.truncate(expected_hs_len);
                    return Ok((Cow::Owned(hs), pos));
                }
            }
            ensure!(
                input.len() >= pos + 5,
                "truncated ClientHello handshake message"
            );
            ensure!(
                input[pos] == 0x16,
                "expected TLS Handshake record (0x16) during ClientHello reassembly, got 0x{:02x}",
                input[pos]
            );
            ensure!(
                input[pos + 1] == 0x03 && input[pos + 2] <= 0x04,
                "invalid TLS record legacy version: 0x{:02x}{:02x}",
                input[pos + 1],
                input[pos + 2]
            );
            let next_len = u16::from_be_bytes([input[pos + 3], input[pos + 4]]) as usize;
            ensure!(
                next_len > 0 && next_len <= MAX_TLS_RECORD_PLAINTEXT,
                "invalid TLS handshake record length: {next_len}"
            );
            ensure!(
                input.len() >= pos + 5 + next_len,
                "truncated TLS handshake record payload"
            );
            hs.extend_from_slice(&input[pos + 5..pos + 5 + next_len]);
            pos += 5 + next_len;
        }
    } else if input[0] == 0x01 {
        ensure!(input.len() >= 4, "truncated ClientHello handshake message");
        let msg_len =
            ((input[1] as usize) << 16) | ((input[2] as usize) << 8) | (input[3] as usize);
        let expected_hs_len = 4 + msg_len;
        ensure!(
            input.len() >= expected_hs_len,
            "truncated ClientHello handshake message"
        );
        Ok((Cow::Borrowed(&input[..expected_hs_len]), expected_hs_len))
    } else {
        bail!(
            "expected TLS record (0x16) or ClientHello (0x01), got 0x{:02x}",
            input[0]
        )
    }
}

fn parse_client_hello_header(body: &[u8]) -> Result<ClientHelloHeader<'_>> {
    let mut cur = body;

    ensure!(cur.len() >= 34, "ClientHello too short");
    let legacy_version = [cur[0], cur[1]];
    let random = &cur[2..34];
    cur = &cur[34..];

    let legacy_session_id = read_u8_vec(&mut cur).context("truncated legacy_session_id")?;
    let cipher_suites = read_u16_vec(&mut cur).context("truncated cipher_suites")?;
    let legacy_compression_methods =
        read_u8_vec(&mut cur).context("truncated legacy_compression_methods")?;

    let extensions_raw = if !cur.is_empty() {
        Some(read_u16_vec(&mut cur).context("truncated ClientHello extensions")?)
    } else {
        None
    };
    let consumed_len = body.len() - cur.len();

    Ok(ClientHelloHeader {
        legacy_version,
        random,
        legacy_session_id,
        cipher_suites,
        legacy_compression_methods,
        extensions_raw,
        consumed_len,
    })
}

/// Validates all extensions in `extensions_raw` and locates the
/// `encrypted_client_hello` (`0xfe0d`) extension without allocating.
fn scan_outer_extensions_for_ech<'a>(
    ch_body: &'a [u8],
    extensions_raw: Option<&'a [u8]>,
) -> Result<Option<(&'a [u8], usize)>> {
    let Some(mut ext_buf) = extensions_raw else {
        return Ok(None);
    };
    let base_ptr = ch_body.as_ptr() as usize;
    let mut found = None;
    while !ext_buf.is_empty() {
        let ext_type = read_u16(&mut ext_buf).context("truncated extension type")?;
        let ext_data = read_u16_vec(&mut ext_buf).context("truncated extension data")?;
        if ext_type == EXT_ENCRYPTED_CLIENT_HELLO {
            ensure!(
                found.is_none(),
                "duplicate encrypted_client_hello extension in ClientHelloOuter"
            );
            let data_offset = (ext_data.as_ptr() as usize) - base_ptr;
            found = Some((ext_data, data_offset));
        }
    }
    Ok(found)
}

/// Scans a pre-validated raw ClientHello extensions slice for the first
/// extension matching `target_type`, returning its 0-based position and payload.
fn find_extension_in_raw_with_index(
    mut ext_buf: &[u8],
    target_type: u16,
) -> Option<(usize, &[u8])> {
    let mut idx = 0usize;
    while ext_buf.len() >= 4 {
        let ext_type = u16::from_be_bytes([ext_buf[0], ext_buf[1]]);
        let ext_len = usize::from(u16::from_be_bytes([ext_buf[2], ext_buf[3]]));
        ext_buf = &ext_buf[4..];
        if ext_buf.len() < ext_len {
            return None;
        }
        let ext_data = &ext_buf[..ext_len];
        if ext_type == target_type {
            return Some((idx, ext_data));
        }
        ext_buf = &ext_buf[ext_len..];
        idx += 1;
    }
    None
}

#[cfg(test)]
fn parse_client_hello_body(body: &[u8]) -> Result<ParsedClientHello<'_>> {
    let hdr = parse_client_hello_header(body)?;
    let mut extensions = Vec::new();
    if let Some(mut ext_buf) = hdr.extensions_raw {
        while !ext_buf.is_empty() {
            let ext_type = read_u16(&mut ext_buf).context("truncated extension type")?;
            let ext_data = read_u16_vec(&mut ext_buf).context("truncated extension data")?;
            extensions.push(ParsedExtension {
                ext_type,
                data: ext_data,
            });
        }
    }
    Ok(ParsedClientHello {
        legacy_session_id: hdr.legacy_session_id,
        extensions,
    })
}

/// Builds `ClientHelloOuterAAD` by copying `ch_body` and zeroing out the `payload`
/// bytes inside the `encrypted_client_hello` (`0xfe0d`) extension.
fn build_client_hello_outer_aad_buf(
    ch_body: &[u8],
    ech_data_offset: usize,
    ech_data_len: usize,
) -> Result<SmallBuf> {
    let ech_data = &ch_body[ech_data_offset..ech_data_offset + ech_data_len];
    // Layout of ECHClientHello outer:
    // [0]: ech_type (1)
    // [1..5]: cipher_suite (4)
    // [5]: config_id (1)
    // [6..8]: enc_len (2)
    // [8..8+enc_len]: enc
    // [8+enc_len..10+enc_len]: payload_len (2)
    // [10+enc_len..10+enc_len+payload_len]: payload
    ensure!(ech_data.len() >= 10, "truncated ECH outer extension");
    let enc_len = u16::from_be_bytes([ech_data[6], ech_data[7]]) as usize;
    let payload_len_off = 8 + enc_len;
    ensure!(
        ech_data.len() >= payload_len_off + 2,
        "truncated ECH outer payload length"
    );
    let payload_len =
        u16::from_be_bytes([ech_data[payload_len_off], ech_data[payload_len_off + 1]]) as usize;
    let payload_rel_start = payload_len_off + 2;
    let payload_rel_end = payload_rel_start + payload_len;
    ensure!(
        payload_rel_end == ech_data.len(),
        "ECH outer payload length mismatch"
    );

    let mut aad = SmallBuf::from_slice(ch_body);
    let abs_start = ech_data_offset + payload_rel_start;
    let abs_end = ech_data_offset + payload_rel_end;
    aad.as_mut_slice()[abs_start..abs_end].fill(0);
    Ok(aad)
}

/// Wraps a serialized handshake message (`0x01 || u24_len || body`) into one or more
/// `0x16 0x03 0x01 <chunk_len>` TLS Handshake records, each `<= MAX_TLS_RECORD_PLAINTEXT` (16,384 B).
fn wrap_handshake_in_tls_records(handshake: &[u8]) -> Vec<u8> {
    let record_count = handshake.len().div_ceil(MAX_TLS_RECORD_PLAINTEXT);
    let mut out = Vec::with_capacity(handshake.len() + 5 * record_count);
    for chunk in handshake.chunks(MAX_TLS_RECORD_PLAINTEXT) {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Reconstructs `ClientHelloInner` and wraps it in one or more TLS 1.0/1.2 handshake records
/// (`0x16 0x03 0x01 <chunk_len> ...`, each `<= 16,384` bytes).
///
/// Enforces draft-ietf-tls-esni-18 §5.1 / §7.1 validation:
/// - `legacy_session_id` must be empty in `EncodedClientHelloInner`
/// - trailing padding bytes must all be zero
/// - all emitted extension types (direct + expanded `0xfd00`) must be unique
/// - at most one `ech_outer_extensions` (`0xfd00`), non-empty, cannot reference `0xfd00`/`0xfe0d`,
///   and referenced outer extensions must appear in strictly increasing order matching `ClientHelloOuter`
/// - `encrypted_client_hello` (`0xfe0d`) must be present with exact 1-byte payload `[0x01]`
fn reconstruct_client_hello_inner_record(
    encoded_inner: &[u8],
    outer: &ClientHelloHeader<'_>,
    need_handshake: bool,
    need_sni: bool,
) -> Result<(Option<Vec<u8>>, Vec<u8>, Option<String>)> {
    let inner = parse_client_hello_header(encoded_inner)
        .context("failed to parse EncodedClientHelloInner")?;
    ensure!(
        inner.legacy_session_id.is_empty(),
        "EncodedClientHelloInner must have empty legacy_session_id"
    );

    // Verify all trailing padding bytes after extensions are zero (draft-ietf-tls-esni).
    if inner.consumed_len < encoded_inner.len() {
        ensure!(
            encoded_inner[inner.consumed_len..].iter().all(|&b| b == 0),
            "non-zero padding after EncodedClientHelloInner"
        );
    }

    // Reconstruct extensions, expanding `ech_outer_extensions` (0xfd00) in place.
    let mut expanded_exts = SmallExtList::new();
    let mut seen_exts = SmallU16Set::new();
    let mut seen_outer_exts_ext = false;
    let mut saw_inner_ech_ext = false;
    let mut inner_sni: Option<String> = None;
    let mut exts_total_len: usize = 0;

    if let Some(mut ext_buf) = inner.extensions_raw {
        let outer_exts_raw = outer.extensions_raw.unwrap_or(&[]);
        while !ext_buf.is_empty() {
            let ext_type = read_u16(&mut ext_buf).context("truncated extension type")?;
            let ext_data = read_u16_vec(&mut ext_buf).context("truncated extension data")?;
            if ext_type == EXT_ECH_OUTER_EXTENSIONS {
                ensure!(
                    !seen_outer_exts_ext,
                    "duplicate ech_outer_extensions (0xfd00) in ClientHelloInner"
                );
                seen_outer_exts_ext = true;

                let mut list = ext_data;
                let mut types_bytes =
                    read_u8_vec(&mut list).context("invalid ech_outer_extensions length")?;
                ensure!(
                    list.is_empty() && !types_bytes.is_empty() && types_bytes.len() % 2 == 0,
                    "malformed or empty ech_outer_extensions payload"
                );
                let mut last_outer_idx: Option<usize> = None;
                while !types_bytes.is_empty() {
                    let ref_type = read_u16(&mut types_bytes)?;
                    ensure!(
                        ref_type != EXT_ENCRYPTED_CLIENT_HELLO
                            && ref_type != EXT_ECH_OUTER_EXTENSIONS,
                        "ech_outer_extensions cannot reference 0x{ref_type:04x}"
                    );
                    ensure!(
                        seen_exts.insert(ref_type),
                        "duplicate extension 0x{ref_type:04x} in ClientHelloInner"
                    );
                    let (outer_idx, outer_ext_data) =
                        find_extension_in_raw_with_index(outer_exts_raw, ref_type).with_context(
                            || {
                                format!(
                                    "ech_outer_extensions referenced missing outer extension 0x{ref_type:04x}"
                                )
                            },
                        )?;
                    if let Some(prev_idx) = last_outer_idx {
                        ensure!(
                            outer_idx > prev_idx,
                            "ech_outer_extensions referenced out-of-order outer extension 0x{ref_type:04x}"
                        );
                    }
                    last_outer_idx = Some(outer_idx);

                    if need_sni && ref_type == EXT_SERVER_NAME && inner_sni.is_none() {
                        inner_sni = parse_sni_extension(outer_ext_data);
                    }
                    exts_total_len += 4 + outer_ext_data.len();
                    expanded_exts.push((ref_type, outer_ext_data));
                }
            } else {
                ensure!(
                    seen_exts.insert(ext_type),
                    "duplicate extension 0x{ext_type:04x} in ClientHelloInner"
                );
                if ext_type == EXT_ENCRYPTED_CLIENT_HELLO {
                    ensure!(
                        ext_data == [ECH_TYPE_INNER],
                        "ClientHelloInner encrypted_client_hello extension must have payload [0x01]"
                    );
                    saw_inner_ech_ext = true;
                }
                if need_sni && ext_type == EXT_SERVER_NAME {
                    inner_sni = parse_sni_extension(ext_data);
                }
                exts_total_len += 4 + ext_data.len();
                expanded_exts.push((ext_type, ext_data));
            }
        }
    }

    ensure!(
        saw_inner_ech_ext,
        "ClientHelloInner missing encrypted_client_hello (0xfe0d) inner extension"
    );

    let exts_len_u16 = u16::try_from(exts_total_len).context("inner extensions overflow u16")?;
    let session_id_len_u8 =
        u8::try_from(outer.legacy_session_id.len()).context("session_id overflow")?;
    let cipher_suites_len_u16 =
        u16::try_from(inner.cipher_suites.len()).context("cipher_suites overflow")?;
    let comp_len_u8 = u8::try_from(inner.legacy_compression_methods.len())
        .context("compression_methods overflow")?;

    let body_len = 34
        + 1
        + outer.legacy_session_id.len()
        + 2
        + inner.cipher_suites.len()
        + 1
        + inner.legacy_compression_methods.len()
        + 2
        + exts_total_len;
    ensure!(body_len <= 0x00ff_ffff, "ClientHello body too large");
    let handshake_len = 4 + body_len;

    let write_handshake_into = |out: &mut Vec<u8>| {
        out.push(0x01);
        out.push(((body_len >> 16) & 0xff) as u8);
        out.push(((body_len >> 8) & 0xff) as u8);
        out.push((body_len & 0xff) as u8);
        out.extend_from_slice(&inner.legacy_version);
        out.extend_from_slice(inner.random);
        out.push(session_id_len_u8);
        out.extend_from_slice(outer.legacy_session_id);
        out.extend_from_slice(&cipher_suites_len_u16.to_be_bytes());
        out.extend_from_slice(inner.cipher_suites);
        out.push(comp_len_u8);
        out.extend_from_slice(inner.legacy_compression_methods);
        out.extend_from_slice(&exts_len_u16.to_be_bytes());
        for &(ext_type, ext_data) in expanded_exts.iter() {
            out.extend_from_slice(&ext_type.to_be_bytes());
            out.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
            out.extend_from_slice(ext_data);
        }
    };

    // Single-allocation fast path when caller only wants TLS records and handshake fits in one record.
    if !need_handshake && handshake_len <= MAX_TLS_RECORD_PLAINTEXT {
        let mut out = Vec::with_capacity(5 + handshake_len);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(handshake_len as u16).to_be_bytes());
        write_handshake_into(&mut out);
        debug_assert_eq!(out.len(), 5 + handshake_len);
        return Ok((None, out, inner_sni));
    }

    let mut handshake = Vec::with_capacity(handshake_len);
    write_handshake_into(&mut handshake);
    debug_assert_eq!(handshake.len(), handshake_len);

    let tls_records = wrap_handshake_in_tls_records(&handshake);
    Ok((need_handshake.then_some(handshake), tls_records, inner_sni))
}

#[cfg(test)]
fn wrap_handshake_client_hello(body: &[u8]) -> Result<Vec<u8>> {
    ensure!(body.len() <= 0x00ff_ffff, "ClientHello body too large");
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(0x01);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    Ok(out)
}

#[cfg(test)]
fn wrap_tls_handshake_record(handshake: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(handshake.len()).context("ClientHello exceeds single TLS record")?;
    let mut out = Vec::with_capacity(5 + handshake.len());
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(handshake);
    Ok(out)
}

fn parse_sni_extension(mut data: &[u8]) -> Option<String> {
    let mut list = read_u16_vec(&mut data).ok()?;
    while !list.is_empty() {
        let name_type = read_u8(&mut list).ok()?;
        let name_bytes = read_u16_vec(&mut list).ok()?;
        if name_type == 0 {
            return std::str::from_utf8(name_bytes).ok().map(str::to_owned);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Key & wire helpers
// ---------------------------------------------------------------------------

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| anyhow::anyhow!("base64 decode failed: {e}"))
}

fn parse_x25519_private_key(bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.len() == 32 {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(bytes);
        return Ok(sk);
    }
    // Support standard PKCS#8 v1 DER wrapping for X25519 (48 bytes: 16-byte header + 32-byte key).
    const PKCS8_X25519_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04,
        0x20,
    ];
    if bytes.len() == 48 && bytes[..16] == PKCS8_X25519_PREFIX {
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&bytes[16..48]);
        return Ok(sk);
    }
    bail!(
        "unsupported X25519 private key length: {} (expected 32 raw bytes or 48-byte PKCS#8 DER)",
        bytes.len()
    )
}

fn build_x25519_keypair(sk: &[u8; 32]) -> Result<(Arc<PrivateKey>, [u8; 32])> {
    let priv_key = PrivateKey::from_private_key(&X25519, sk)
        .map_err(|_| anyhow::anyhow!("invalid X25519 private key"))?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("failed to derive X25519 public key"))?;
    let mut pk = [0u8; 32];
    pk.copy_from_slice(pub_key.as_ref());
    Ok((Arc::new(priv_key), pk))
}

#[cfg(test)]
fn derive_x25519_public_key(sk: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(build_x25519_keypair(sk)?.1)
}

fn read_u8(buf: &mut &[u8]) -> Result<u8> {
    ensure!(!buf.is_empty(), "unexpected EOF reading u8");
    let v = buf[0];
    *buf = &buf[1..];
    Ok(v)
}

fn read_u16(buf: &mut &[u8]) -> Result<u16> {
    ensure!(buf.len() >= 2, "unexpected EOF reading u16");
    let v = u16::from_be_bytes([buf[0], buf[1]]);
    *buf = &buf[2..];
    Ok(v)
}

fn read_u8_vec<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = usize::from(read_u8(buf)?);
    ensure!(buf.len() >= len, "unexpected EOF reading u8-prefixed vec");
    let slice = &buf[..len];
    *buf = &buf[len..];
    Ok(slice)
}

fn read_u16_vec<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = usize::from(read_u16(buf)?);
    ensure!(buf.len() >= len, "unexpected EOF reading u16-prefixed vec");
    let slice = &buf[..len];
    *buf = &buf[len..];
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keypair() -> ([u8; 32], [u8; 32]) {
        let sk = [0x42u8; 32];
        let pk = derive_x25519_public_key(&sk).expect("derive public key");
        (sk, pk)
    }

    fn build_test_ech_config(config_id: u8, pk: &[u8; 32], public_name: &str) -> Vec<u8> {
        let mut contents = Vec::new();
        contents.push(config_id);
        contents.extend_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&(pk.len() as u16).to_be_bytes());
        contents.extend_from_slice(pk);
        // 2 cipher suites: AES-128-GCM and ChaCha20Poly1305
        contents.extend_from_slice(&8u16.to_be_bytes());
        contents.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&AEAD_AES_128_GCM.to_be_bytes());
        contents.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        contents.extend_from_slice(&AEAD_CHACHA20_POLY1305.to_be_bytes());
        contents.push(64); // maximum_name_length
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name.as_bytes());
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions

        let mut ech_cfg = Vec::with_capacity(4 + contents.len());
        ech_cfg.extend_from_slice(&ECH_VERSION.to_be_bytes());
        ech_cfg.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        ech_cfg.extend_from_slice(&contents);
        ech_cfg
    }

    fn build_test_ech_config_list(configs: &[Vec<u8>]) -> Vec<u8> {
        let total: usize = configs.iter().map(Vec::len).sum();
        let mut out = Vec::with_capacity(2 + total);
        out.extend_from_slice(&(total as u16).to_be_bytes());
        for c in configs {
            out.extend_from_slice(c);
        }
        out
    }

    /// Test-only HPKE Base-mode single-shot seal (`SealBase`).
    fn hpke_seal_single_shot(
        pk_r: &[u8; 32],
        suite: HpkeCipherSuite,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let eph_sk_bytes = [0x11u8; 32];
        let eph_priv = PrivateKey::from_private_key(&X25519, &eph_sk_bytes).unwrap();
        let enc = eph_priv.compute_public_key().unwrap().as_ref().to_vec();
        let peer_pub = UnparsedPublicKey::new(&X25519, pk_r);
        let dh = agreement::agree(&eph_priv, &peer_pub, (), |s| Ok(s.to_vec())).unwrap();

        let mut kem_context = [0u8; 64];
        kem_context[..32].copy_from_slice(&enc);
        kem_context[32..].copy_from_slice(pk_r);

        let suite_id = kem_suite_id();
        let eae_prk = labeled_extract(&suite_id, b"", b"eae_prk", &dh);
        let mut shared_arr = [0u8; 32];
        labeled_expand_into(
            &suite_id,
            &eae_prk,
            b"shared_secret",
            &kem_context,
            &mut shared_arr,
        )
        .unwrap();

        let (key_buf, key_len, nonce_bytes) =
            hpke_key_schedule_base(suite, &shared_arr, info).unwrap();
        let alg = match suite.aead_id {
            AEAD_AES_128_GCM => &AES_128_GCM,
            AEAD_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
            _ => unreachable!(),
        };
        let key = LessSafeKey::new(UnboundKey::new(alg, &key_buf[..key_len]).unwrap());
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut ct = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut ct)
            .unwrap();
        (enc, ct)
    }

    fn build_sni_ext(host: &str) -> Vec<u8> {
        let mut list = Vec::new();
        list.push(0u8); // host_name
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host.as_bytes());
        let mut ext = Vec::new();
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);
        ext
    }

    fn build_client_hello_body(session_id: &[u8], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression methods len
        body.push(0); // null
        let ext_len: usize = exts.iter().map(|(_, d)| 4 + d.len()).sum();
        body.extend_from_slice(&(ext_len as u16).to_be_bytes());
        for (ty, data) in exts {
            body.extend_from_slice(&ty.to_be_bytes());
            body.extend_from_slice(&(data.len() as u16).to_be_bytes());
            body.extend_from_slice(data);
        }
        body
    }

    #[test]
    fn ech_config_list_parse_and_lookup() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(7, &pk, "public.example.com");
        let list = build_test_ech_config_list(&[raw_cfg]);

        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();
        assert_eq!(server_cfg.public_name(), "public.example.com");
        assert!(server_cfg.lookup_config(7).is_some());
        assert!(server_cfg.lookup_config(99).is_none());
        assert_eq!(server_cfg.ech_config_list_bytes(), list);

        // Base64 constructor round-trip
        let b64_cfg =
            EchServerConfig::from_base64(&STANDARD.encode(&list), &STANDARD.encode(sk)).unwrap();
        assert_eq!(b64_cfg.public_name(), "public.example.com");
    }

    #[test]
    fn hpke_seal_open_roundtrip_aes128_and_chacha20() {
        let (sk, pk) = test_keypair();
        for aead_id in [AEAD_AES_128_GCM, AEAD_CHACHA20_POLY1305] {
            let suite = HpkeCipherSuite {
                kdf_id: KDF_HKDF_SHA256,
                aead_id,
            };
            let info = b"tls ech\0test-config";
            let aad = b"client-hello-outer-aad";
            let pt = b"encoded-client-hello-inner-payload";
            let (enc, ct) = hpke_seal_single_shot(&pk, suite, info, aad, pt);
            let opened = hpke_open_single_shot(&sk, &pk, suite, &enc, info, aad, &ct).unwrap();
            assert_eq!(opened, pt);

            // Tampered AAD must fail
            assert!(hpke_open_single_shot(&sk, &pk, suite, &enc, info, b"wrong-aad", &ct).is_err());
        }
    }

    #[test]
    fn client_hello_outer_to_inner_reconstruction() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(42, &pk, "outer.example.com");
        let list = build_test_ech_config_list(&[raw_cfg.clone()]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();

        let suite = HpkeCipherSuite {
            kdf_id: KDF_HKDF_SHA256,
            aead_id: AEAD_AES_128_GCM,
        };

        // Build EncodedClientHelloInner with empty session_id, inner SNI, inner ECH marker,
        // and ech_outer_extensions referencing supported_versions (0x002b) and key_share (0x0033).
        let outer_ext_refs = vec![4u8, 0x00, 0x2b, 0x00, 0x33];
        let mut encoded_inner = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("secret.example.com")),
                (EXT_ECH_OUTER_EXTENSIONS, outer_ext_refs),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        // Append valid zero padding
        encoded_inner.extend_from_slice(&[0u8; 16]);

        // Placeholder ECH outer extension (payload_len = encoded_inner.len() + 16 AEAD tag)
        let payload_len = encoded_inner.len() + 16;
        let build_outer_ech_ext = |enc: &[u8], payload: &[u8]| -> Vec<u8> {
            let mut ext = Vec::new();
            ext.push(ECH_TYPE_OUTER);
            ext.extend_from_slice(&suite.kdf_id.to_be_bytes());
            ext.extend_from_slice(&suite.aead_id.to_be_bytes());
            ext.push(42); // config_id
            ext.extend_from_slice(&(enc.len() as u16).to_be_bytes());
            ext.extend_from_slice(enc);
            ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            ext.extend_from_slice(payload);
            ext
        };

        let session_id = [0x99u8; 32];
        let supported_versions_data = vec![0x02, 0x03, 0x04];
        let key_share_data = vec![0xde, 0xad, 0xbe, 0xef];

        // First build with dummy enc/zero payload to get AAD after we know enc.
        let mut info = Vec::new();
        info.extend_from_slice(ECH_INFO_PREFIX);
        info.extend_from_slice(&raw_cfg);

        // Compute ephemeral enc deterministically via seal with dummy AAD, then seal with real AAD.
        let (enc, _) = hpke_seal_single_shot(&pk, suite, &info, b"", &encoded_inner);
        let zero_payload = vec![0u8; payload_len];
        let outer_aad = build_client_hello_body(
            &session_id,
            &[
                (EXT_SERVER_NAME, build_sni_ext("outer.example.com")),
                (0x002b, supported_versions_data.clone()),
                (0x0033, key_share_data.clone()),
                (
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(&enc, &zero_payload),
                ),
            ],
        );

        let (enc2, real_payload) =
            hpke_seal_single_shot(&pk, suite, &info, &outer_aad, &encoded_inner);
        assert_eq!(enc, enc2);

        let outer_body = build_client_hello_body(
            &session_id,
            &[
                (EXT_SERVER_NAME, build_sni_ext("outer.example.com")),
                (0x002b, supported_versions_data.clone()),
                (0x0033, key_share_data.clone()),
                (
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(&enc2, &real_payload),
                ),
            ],
        );
        let outer_record =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer_body).unwrap()).unwrap();

        let outcome = server_cfg.process_client_hello(&outer_record).unwrap();
        match outcome {
            EchDecryptOutcome::Decrypted {
                inner_client_hello,
                inner_tls_record,
                inner_sni,
                config_id,
            } => {
                assert_eq!(config_id, 42);
                assert_eq!(inner_sni.as_deref(), Some("secret.example.com"));
                assert_eq!(inner_tls_record[0], 0x16);
                let parsed_inner = parse_client_hello_body(&inner_client_hello[4..]).unwrap();
                assert_eq!(parsed_inner.legacy_session_id, &session_id);
                assert!(
                    parsed_inner
                        .extensions
                        .iter()
                        .any(|e| e.ext_type == 0x002b
                            && e.data == supported_versions_data.as_slice())
                );
                assert!(
                    parsed_inner
                        .extensions
                        .iter()
                        .any(|e| e.ext_type == 0x0033 && e.data == key_share_data.as_slice())
                );
                assert!(
                    !parsed_inner
                        .extensions
                        .iter()
                        .any(|e| e.ext_type == EXT_ECH_OUTER_EXTENSIONS)
                );
            }
            other => panic!("expected Decrypted, got {other:?}"),
        }
    }

    #[test]
    fn grease_and_unknown_config_id_fallback() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(7, &pk, "fallback.example.com");
        let list = build_test_ech_config_list(&[raw_cfg]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();

        // Case 1: Unknown config_id (GREASE)
        let mut grease_ext = Vec::new();
        grease_ext.push(ECH_TYPE_OUTER);
        grease_ext.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        grease_ext.extend_from_slice(&AEAD_AES_128_GCM.to_be_bytes());
        grease_ext.push(99); // unknown config_id
        grease_ext.extend_from_slice(&32u16.to_be_bytes());
        grease_ext.extend_from_slice(&[0x55; 32]);
        grease_ext.extend_from_slice(&48u16.to_be_bytes());
        grease_ext.extend_from_slice(&[0x77; 48]);

        let body1 =
            build_client_hello_body(&[1, 2, 3], &[(EXT_ENCRYPTED_CLIENT_HELLO, grease_ext)]);
        let rec1 =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&body1).unwrap()).unwrap();
        assert_eq!(
            server_cfg.process_client_hello(&rec1).unwrap(),
            EchDecryptOutcome::FallbackToOuter {
                public_name: "fallback.example.com".into(),
                reason: EchFallbackReason::UnknownConfigId(99),
            }
        );

        // Case 2: Matching config_id (7) but random GREASE ciphertext -> DecryptionFailed
        let mut grease_ext2 = Vec::new();
        grease_ext2.push(ECH_TYPE_OUTER);
        grease_ext2.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        grease_ext2.extend_from_slice(&AEAD_AES_128_GCM.to_be_bytes());
        grease_ext2.push(7);
        grease_ext2.extend_from_slice(&32u16.to_be_bytes());
        grease_ext2.extend_from_slice(&[0x55; 32]);
        grease_ext2.extend_from_slice(&48u16.to_be_bytes());
        grease_ext2.extend_from_slice(&[0x77; 48]);

        let body2 =
            build_client_hello_body(&[1, 2, 3], &[(EXT_ENCRYPTED_CLIENT_HELLO, grease_ext2)]);
        let rec2 =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&body2).unwrap()).unwrap();
        assert_eq!(
            server_cfg.process_client_hello(&rec2).unwrap(),
            EchDecryptOutcome::FallbackToOuter {
                public_name: "fallback.example.com".into(),
                reason: EchFallbackReason::DecryptionFailed,
            }
        );
    }

    #[test]
    fn non_ech_client_hello_returns_not_ech() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(7, &pk, "public.example.com");
        let list = build_test_ech_config_list(&[raw_cfg]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();

        let body = build_client_hello_body(
            &[],
            &[(EXT_SERVER_NAME, build_sni_ext("plain.example.com"))],
        );
        let rec = wrap_tls_handshake_record(&wrap_handshake_client_hello(&body).unwrap()).unwrap();
        assert_eq!(
            server_cfg.process_client_hello(&rec).unwrap(),
            EchDecryptOutcome::NotEch
        );
        assert_eq!(
            server_cfg
                .process_client_hello_for_tls_record(&rec)
                .unwrap(),
            None
        );
    }

    #[test]
    fn fast_tls_record_path_and_chacha20_suite() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(19, &pk, "outer.example.com");
        let list = build_test_ech_config_list(&[raw_cfg.clone()]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();
        let entry = server_cfg.lookup_config(19).unwrap();

        let suite = HpkeCipherSuite {
            kdf_id: KDF_HKDF_SHA256,
            aead_id: AEAD_CHACHA20_POLY1305,
        };
        let encoded_inner = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("chacha.example.com")),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        let payload_len = encoded_inner.len() + 16;
        let build_outer_ech_ext = |enc: &[u8], payload: &[u8]| -> Vec<u8> {
            let mut ext = Vec::new();
            ext.push(ECH_TYPE_OUTER);
            ext.extend_from_slice(&suite.kdf_id.to_be_bytes());
            ext.extend_from_slice(&suite.aead_id.to_be_bytes());
            ext.push(19);
            ext.extend_from_slice(&(enc.len() as u16).to_be_bytes());
            ext.extend_from_slice(enc);
            ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            ext.extend_from_slice(payload);
            ext
        };
        let info = entry.hpke_info();
        let (enc, _) = hpke_seal_single_shot(&pk, suite, info, b"", &encoded_inner);
        let outer_aad = build_client_hello_body(
            &[0x33; 16],
            &[(
                EXT_ENCRYPTED_CLIENT_HELLO,
                build_outer_ech_ext(&enc, &vec![0u8; payload_len]),
            )],
        );
        let (enc2, real_payload) =
            hpke_seal_single_shot(&pk, suite, info, &outer_aad, &encoded_inner);
        let outer_body = build_client_hello_body(
            &[0x33; 16],
            &[(
                EXT_ENCRYPTED_CLIENT_HELLO,
                build_outer_ech_ext(&enc2, &real_payload),
            )],
        );
        let outer_record =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer_body).unwrap()).unwrap();

        let fast_record = server_cfg
            .process_client_hello_for_tls_record(&outer_record)
            .unwrap()
            .expect("expected decrypted TLS record");
        match server_cfg.process_client_hello(&outer_record).unwrap() {
            EchDecryptOutcome::Decrypted {
                inner_tls_record,
                inner_client_hello,
                inner_sni,
                config_id,
            } => {
                assert_eq!(config_id, 19);
                assert_eq!(inner_sni.as_deref(), Some("chacha.example.com"));
                assert_eq!(fast_record, inner_tls_record);
                assert_eq!(&inner_tls_record[5..], inner_client_hello.as_slice());
            }
            other => panic!("expected Decrypted, got {other:?}"),
        }
    }

    #[test]
    fn small_u16_set_handles_overflow_and_duplicates() {
        let mut set = SmallU16Set::new();
        for i in 0..48u16 {
            assert!(set.insert(i));
            assert!(!set.insert(i));
        }
        assert!(!set.insert(0));
        assert!(!set.insert(31));
        assert!(!set.insert(32));
        assert!(!set.insert(47));
    }

    /// Test-only stateful HPKE Base-mode sender (`SetupBaseS` + `Seal` with seq counter).
    struct TestHpkeSender {
        enc: Vec<u8>,
        key: LessSafeKey,
        base_nonce: [u8; 12],
        seq: u64,
    }

    impl TestHpkeSender {
        fn setup_base_s(
            pk_r: &[u8; 32],
            suite: HpkeCipherSuite,
            info: &[u8],
            eph_sk_bytes: [u8; 32],
        ) -> Self {
            let eph_priv = PrivateKey::from_private_key(&X25519, &eph_sk_bytes).unwrap();
            let enc = eph_priv.compute_public_key().unwrap().as_ref().to_vec();
            let peer_pub = UnparsedPublicKey::new(&X25519, pk_r);
            let dh = agreement::agree(&eph_priv, &peer_pub, (), |s| Ok(s.to_vec())).unwrap();

            let mut kem_context = [0u8; 64];
            kem_context[..32].copy_from_slice(&enc);
            kem_context[32..].copy_from_slice(pk_r);

            let suite_id = kem_suite_id();
            let eae_prk = labeled_extract(&suite_id, b"", b"eae_prk", &dh);
            let mut shared_arr = [0u8; 32];
            labeled_expand_into(
                &suite_id,
                &eae_prk,
                b"shared_secret",
                &kem_context,
                &mut shared_arr,
            )
            .unwrap();

            let (key_buf, key_len, base_nonce) =
                hpke_key_schedule_base(suite, &shared_arr, info).unwrap();
            let alg = match suite.aead_id {
                AEAD_AES_128_GCM => &AES_128_GCM,
                AEAD_CHACHA20_POLY1305 => &CHACHA20_POLY1305,
                _ => unreachable!(),
            };
            let key = LessSafeKey::new(UnboundKey::new(alg, &key_buf[..key_len]).unwrap());
            Self {
                enc,
                key,
                base_nonce,
                seq: 0,
            }
        }

        fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
            let nonce =
                Nonce::assume_unique_for_key(compute_hpke_nonce(&self.base_nonce, self.seq));
            let mut ct = plaintext.to_vec();
            self.key
                .seal_in_place_append_tag(nonce, Aad::from(aad), &mut ct)
                .unwrap();
            self.seq += 1;
            ct
        }
    }

    fn build_outer_ech_ext(
        suite: HpkeCipherSuite,
        config_id: u8,
        enc: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.push(ECH_TYPE_OUTER);
        ext.extend_from_slice(&suite.kdf_id.to_be_bytes());
        ext.extend_from_slice(&suite.aead_id.to_be_bytes());
        ext.push(config_id);
        ext.extend_from_slice(&(enc.len() as u16).to_be_bytes());
        ext.extend_from_slice(enc);
        ext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        ext.extend_from_slice(payload);
        ext
    }

    fn seal_outer_client_hello_body(
        pk_r: &[u8; 32],
        raw_cfg: &[u8],
        config_id: u8,
        suite: HpkeCipherSuite,
        session_id: &[u8],
        outer_extra_exts: &[(u16, Vec<u8>)],
        encoded_inner: &[u8],
    ) -> Vec<u8> {
        let mut info = Vec::new();
        info.extend_from_slice(ECH_INFO_PREFIX);
        info.extend_from_slice(raw_cfg);

        let payload_len = encoded_inner.len() + 16;
        let (enc, _) = hpke_seal_single_shot(pk_r, suite, &info, b"", encoded_inner);
        let mut aad_exts = outer_extra_exts.to_vec();
        aad_exts.push((
            EXT_ENCRYPTED_CLIENT_HELLO,
            build_outer_ech_ext(suite, config_id, &enc, &vec![0u8; payload_len]),
        ));
        let outer_aad = build_client_hello_body(session_id, &aad_exts);

        let (enc2, real_payload) =
            hpke_seal_single_shot(pk_r, suite, &info, &outer_aad, encoded_inner);
        assert_eq!(enc, enc2);

        let mut real_exts = outer_extra_exts.to_vec();
        real_exts.push((
            EXT_ENCRYPTED_CLIENT_HELLO,
            build_outer_ech_ext(suite, config_id, &enc2, &real_payload),
        ));
        build_client_hello_body(session_id, &real_exts)
    }

    fn split_handshake_into_records(handshake: &[u8], chunk_sizes: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        for &sz in chunk_sizes {
            if offset >= handshake.len() {
                break;
            }
            let end = (offset + sz).min(handshake.len());
            let chunk = &handshake[offset..end];
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            offset = end;
        }
        while offset < handshake.len() {
            let end = (offset + MAX_TLS_RECORD_PLAINTEXT).min(handshake.len());
            let chunk = &handshake[offset..end];
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            offset = end;
        }
        out
    }

    #[test]
    fn large_reconstructed_client_hello_inner_is_chunked_into_16k_records() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(11, &pk, "outer.example.com");
        let list = build_test_ech_config_list(&[raw_cfg.clone()]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();
        let suite = HpkeCipherSuite {
            kdf_id: KDF_HKDF_SHA256,
            aead_id: AEAD_AES_128_GCM,
        };

        // Construct an outer extension > 16,384 bytes referenced via 0xfd00 (e.g. huge PQ key_share
        // / padding), so reconstructed ClientHelloInner exceeds MAX_TLS_RECORD_PLAINTEXT (16,384 B).
        let big_ext_data = vec![0xab; 18_000];
        let encoded_inner = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("pq-large.example.com")),
                (EXT_ECH_OUTER_EXTENSIONS, vec![2u8, 0x00, 0x33]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );

        let outer_body = seal_outer_client_hello_body(
            &pk,
            &raw_cfg,
            11,
            suite,
            &[0x22; 32],
            &[
                (EXT_SERVER_NAME, build_sni_ext("outer.example.com")),
                (0x0033, big_ext_data.clone()),
            ],
            &encoded_inner,
        );
        let outer_hs = wrap_handshake_client_hello(&outer_body).unwrap();
        assert!(outer_hs.len() > MAX_TLS_RECORD_PLAINTEXT);
        let outer_records = wrap_handshake_in_tls_records(&outer_hs);

        // Verify outer_client_hello_record_len handles multi-record >16 KiB outer CH.
        assert_eq!(
            outer_client_hello_record_len(&outer_records).unwrap(),
            Some(outer_records.len())
        );

        // Verify process_client_hello returns multi-record inner_tls_record and intact inner_client_hello.
        let outcome = server_cfg.process_client_hello(&outer_records).unwrap();
        let (inner_hs, inner_records) = match outcome {
            EchDecryptOutcome::Decrypted {
                inner_client_hello,
                inner_tls_record,
                inner_sni,
                config_id,
            } => {
                assert_eq!(config_id, 11);
                assert_eq!(inner_sni.as_deref(), Some("pq-large.example.com"));
                assert!(inner_client_hello.len() > MAX_TLS_RECORD_PLAINTEXT);
                (inner_client_hello, inner_tls_record)
            }
            other => panic!("expected Decrypted, got {other:?}"),
        };

        // Walk each TLS record in inner_records and verify <= 16,384 bytes and exact reassembly.
        let mut pos = 0usize;
        let mut record_count = 0usize;
        let mut reassembled = Vec::new();
        while pos < inner_records.len() {
            assert_eq!(&inner_records[pos..pos + 3], &[0x16, 0x03, 0x01]);
            let rec_len =
                u16::from_be_bytes([inner_records[pos + 3], inner_records[pos + 4]]) as usize;
            assert!(rec_len > 0 && rec_len <= MAX_TLS_RECORD_PLAINTEXT);
            reassembled.extend_from_slice(&inner_records[pos + 5..pos + 5 + rec_len]);
            pos += 5 + rec_len;
            record_count += 1;
        }
        assert_eq!(pos, inner_records.len());
        assert_eq!(record_count, 2);
        assert_eq!(reassembled, inner_hs);
        assert_eq!(
            outer_client_hello_record_len(&inner_records).unwrap(),
            Some(inner_records.len())
        );

        // Verify fast-path process_client_hello_for_tls_records matches and reports consumed bytes.
        let (fast_records, consumed) = server_cfg
            .process_client_hello_for_tls_records(&outer_records)
            .unwrap()
            .expect("expected decrypted records");
        assert_eq!(consumed, outer_records.len());
        assert_eq!(fast_records, inner_records);
    }

    #[test]
    fn fragmented_outer_client_hello_reassembly_and_record_len_checks() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(23, &pk, "outer.example.com");
        let list = build_test_ech_config_list(&[raw_cfg.clone()]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();
        let suite = HpkeCipherSuite {
            kdf_id: KDF_HKDF_SHA256,
            aead_id: AEAD_AES_128_GCM,
        };

        let encoded_inner = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("frag.example.com")),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        let outer_body = seal_outer_client_hello_body(
            &pk,
            &raw_cfg,
            23,
            suite,
            &[0x44; 16],
            &[(EXT_SERVER_NAME, build_sni_ext("outer.example.com"))],
            &encoded_inner,
        );
        let outer_hs = wrap_handshake_client_hello(&outer_body).unwrap();

        // Split aggressively: 1 byte (just 0x01), 3 bytes (u24 length), 17 bytes, 31 bytes, rest.
        let fragmented = split_handshake_into_records(&outer_hs, &[1, 3, 17, 31]);

        // Every strict prefix must return Ok(None) from outer_client_hello_record_len.
        assert_eq!(outer_client_hello_record_len(&[]).unwrap(), None);
        for prefix_len in 1..fragmented.len() {
            assert_eq!(
                outer_client_hello_record_len(&fragmented[..prefix_len]).unwrap(),
                None,
                "prefix_len={prefix_len} should be incomplete"
            );
        }
        assert_eq!(
            outer_client_hello_record_len(&fragmented).unwrap(),
            Some(fragmented.len())
        );

        // Append trailing pipelined bytes (e.g. ChangeCipherSpec) and verify consumed length stops at outer CH.
        let mut with_trailing = fragmented.clone();
        with_trailing.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert_eq!(
            outer_client_hello_record_len(&with_trailing).unwrap(),
            Some(fragmented.len())
        );

        let (inner_records, consumed) = server_cfg
            .process_client_hello_for_tls_records(&with_trailing)
            .unwrap()
            .expect("expected decrypted fragmented ClientHello");
        assert_eq!(consumed, fragmented.len());
        match server_cfg.process_client_hello(&with_trailing).unwrap() {
            EchDecryptOutcome::Decrypted {
                inner_sni,
                inner_tls_record,
                ..
            } => {
                assert_eq!(inner_sni.as_deref(), Some("frag.example.com"));
                assert_eq!(inner_tls_record, inner_records);
            }
            other => panic!("expected Decrypted, got {other:?}"),
        }

        // Invalid record headers must error.
        assert!(outer_client_hello_record_len(&[0x17, 0x03, 0x03, 0x00, 0x05]).is_err());
        assert!(outer_client_hello_record_len(&[0x16, 0x02, 0x01, 0x00, 0x05]).is_err());
        assert!(outer_client_hello_record_len(&[0x16, 0x03, 0x05, 0x00, 0x05]).is_err());
        assert!(outer_client_hello_record_len(&[0x16, 0x03, 0x01, 0x00, 0x00]).is_err());
        assert!(outer_client_hello_record_len(&[0x16, 0x03, 0x01, 0x40, 0x01]).is_err());
        assert!(outer_client_hello_record_len(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x02]).is_err());
    }

    #[test]
    fn strict_validation_and_fatal_post_decryption_errors() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(5, &pk, "outer.example.com");
        let list = build_test_ech_config_list(&[raw_cfg.clone()]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();
        let suite = HpkeCipherSuite {
            kdf_id: KDF_HKDF_SHA256,
            aead_id: AEAD_AES_128_GCM,
        };
        let outer_exts = vec![
            (EXT_SERVER_NAME, build_sni_ext("outer.example.com")),
            (0x002b, vec![0x02, 0x03, 0x04]),
            (0x0033, vec![0xaa, 0xbb]),
        ];

        let assert_fatal = |label: &str, encoded_inner: &[u8]| {
            let outer_body = seal_outer_client_hello_body(
                &pk,
                &raw_cfg,
                5,
                suite,
                &[0x12; 16],
                &outer_exts,
                encoded_inner,
            );
            let outer_rec =
                wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer_body).unwrap())
                    .unwrap();
            assert!(
                server_cfg.process_client_hello(&outer_rec).is_err(),
                "{label}: process_client_hello must return fatal Err"
            );
            assert!(
                server_cfg
                    .process_client_hello_for_tls_records(&outer_rec)
                    .is_err(),
                "{label}: process_client_hello_for_tls_records must return fatal Err"
            );
        };

        // 1. Missing 0xfe0d inner extension
        let missing_ech =
            build_client_hello_body(&[], &[(EXT_SERVER_NAME, build_sni_ext("a.example.com"))]);
        assert_fatal("missing 0xfe0d", &missing_ech);

        // 2. Wrong 0xfe0d payload (not [0x01])
        let wrong_ech = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("a.example.com")),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![0x01, 0x00]),
            ],
        );
        assert_fatal("wrong 0xfe0d payload", &wrong_ech);

        // 3. Duplicate extension across inner and expanded outer (SNI in both)
        let dup_sni = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("a.example.com")),
                (EXT_ECH_OUTER_EXTENSIONS, vec![2u8, 0x00, 0x00]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        assert_fatal("duplicate SNI across inner and 0xfd00", &dup_sni);

        // 4. Duplicate extension across expanded outer then inner (0x002b in 0xfd00 then direct)
        let dup_after = build_client_hello_body(
            &[],
            &[
                (EXT_ECH_OUTER_EXTENSIONS, vec![2u8, 0x00, 0x2b]),
                (0x002b, vec![0x02, 0x03, 0x04]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        assert_fatal("duplicate ext across 0xfd00 and inner", &dup_after);

        // 5. Empty 0xfd00 list
        let empty_outer_exts = build_client_hello_body(
            &[],
            &[
                (EXT_ECH_OUTER_EXTENSIONS, vec![0u8]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        assert_fatal("empty 0xfd00", &empty_outer_exts);

        // 6. Multiple 0xfd00 extensions
        let multi_outer_exts = build_client_hello_body(
            &[],
            &[
                (EXT_ECH_OUTER_EXTENSIONS, vec![2u8, 0x00, 0x2b]),
                (EXT_ECH_OUTER_EXTENSIONS, vec![2u8, 0x00, 0x33]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        assert_fatal("multiple 0xfd00", &multi_outer_exts);

        // 7. Out-of-order 0xfd00 references (outer has 0x002b before 0x0033)
        let out_of_order = build_client_hello_body(
            &[],
            &[
                (EXT_ECH_OUTER_EXTENSIONS, vec![4u8, 0x00, 0x33, 0x00, 0x2b]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        assert_fatal("out-of-order 0xfd00", &out_of_order);

        // 8. 0xfd00 referencing 0xfe0d or 0xfd00
        let ref_ech = build_client_hello_body(
            &[],
            &[
                (EXT_ECH_OUTER_EXTENSIONS, vec![2u8, 0xfe, 0x0d]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        assert_fatal("0xfd00 referencing 0xfe0d", &ref_ech);

        let ref_self = build_client_hello_body(
            &[],
            &[
                (EXT_ECH_OUTER_EXTENSIONS, vec![2u8, 0xfd, 0x00]),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );
        assert_fatal("0xfd00 referencing 0xfd00", &ref_self);

        // 9. Post-decryption non-empty legacy_session_id or non-zero padding -> fatal Err
        let non_empty_sid = build_client_hello_body(
            &[0x01, 0x02],
            &[(EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER])],
        );
        assert_fatal("non-empty inner legacy_session_id", &non_empty_sid);

        let mut bad_padding =
            build_client_hello_body(&[], &[(EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER])]);
        bad_padding.extend_from_slice(&[0x00, 0x00, 0x01]);
        assert_fatal("non-zero padding", &bad_padding);

        // 10. ClientHelloOuter carrying ech_type == inner (1) -> fatal Err
        let outer_with_inner_ech =
            build_client_hello_body(&[], &[(EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER])]);
        let outer_inner_rec =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer_with_inner_ech).unwrap())
                .unwrap();
        assert!(server_cfg.process_client_hello(&outer_inner_rec).is_err());
        assert!(
            server_cfg
                .process_client_hello_for_tls_records(&outer_inner_rec)
                .is_err()
        );
    }

    #[test]
    fn multiple_entries_sharing_same_config_id_tries_all_keys() {
        let sk1 = [0x11u8; 32];
        let pk1 = derive_x25519_public_key(&sk1).unwrap();
        let sk2 = [0x22u8; 32];
        let pk2 = derive_x25519_public_key(&sk2).unwrap();

        let shared_id = 77u8;
        let cfg1 = build_test_ech_config(shared_id, &pk1, "first.example.com");
        let cfg2 = build_test_ech_config(shared_id, &pk2, "second.example.com");

        // Build binary key bundle containing both entries under the same config_id = 77.
        let mut bundle = Vec::new();
        for (sk, cfg) in [(&sk1, &cfg1), (&sk2, &cfg2)] {
            bundle.extend_from_slice(&(sk.len() as u16).to_be_bytes());
            bundle.extend_from_slice(sk);
            bundle.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
            bundle.extend_from_slice(cfg);
        }

        let server_cfg = EchServerConfig::from_binary_key_bundle(&bundle).unwrap();
        assert_eq!(server_cfg.lookup_configs(shared_id).count(), 2);

        let suite = HpkeCipherSuite {
            kdf_id: KDF_HKDF_SHA256,
            aead_id: AEAD_AES_128_GCM,
        };
        let encoded_inner = build_client_hello_body(
            &[],
            &[
                (EXT_SERVER_NAME, build_sni_ext("key2.example.com")),
                (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
            ],
        );

        // Encrypt using the SECOND key (sk2/pk2) with the shared config_id = 77.
        let outer_body = seal_outer_client_hello_body(
            &pk2,
            &cfg2,
            shared_id,
            suite,
            &[0x88; 32],
            &[(EXT_SERVER_NAME, build_sni_ext("second.example.com"))],
            &encoded_inner,
        );
        let outer_rec =
            wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer_body).unwrap()).unwrap();

        // First entry fails HPKE open, second entry succeeds!
        match server_cfg.process_client_hello(&outer_rec).unwrap() {
            EchDecryptOutcome::Decrypted {
                inner_sni,
                config_id,
                ..
            } => {
                assert_eq!(config_id, shared_id);
                assert_eq!(inner_sni.as_deref(), Some("key2.example.com"));
            }
            other => panic!("expected Decrypted via second key, got {other:?}"),
        }
        assert!(
            server_cfg
                .process_client_hello_for_tls_records(&outer_rec)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn stateful_hpke_context_hrr_seq0_and_seq1_with_empty_enc() {
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(33, &pk, "hrr.example.com");
        let list = build_test_ech_config_list(&[raw_cfg.clone()]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();

        for aead_id in [AEAD_AES_128_GCM, AEAD_CHACHA20_POLY1305] {
            let suite = HpkeCipherSuite {
                kdf_id: KDF_HKDF_SHA256,
                aead_id,
            };
            let mut info = Vec::new();
            info.extend_from_slice(ECH_INFO_PREFIX);
            info.extend_from_slice(&raw_cfg);

            let mut sender = TestHpkeSender::setup_base_s(&pk, suite, &info, [0x5au8; 32]);
            let enc = sender.enc.clone();

            // CH1 (seq = 0, 32-byte enc)
            let inner1 = build_client_hello_body(
                &[],
                &[
                    (EXT_SERVER_NAME, build_sni_ext("hrr-inner.example.com")),
                    (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
                ],
            );
            let outer1_aad = build_client_hello_body(
                &[0xaa; 32],
                &[(
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(suite, 33, &enc, &vec![0u8; inner1.len() + 16]),
                )],
            );
            let ct1 = sender.seal(&outer1_aad, &inner1);
            let outer1_body = build_client_hello_body(
                &[0xaa; 32],
                &[(
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(suite, 33, &enc, &ct1),
                )],
            );
            let outer1_rec =
                wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer1_body).unwrap())
                    .unwrap();

            let (outcome1, ctx_opt) = server_cfg
                .process_client_hello_with_context(&outer1_rec)
                .unwrap();
            let mut ctx = ctx_opt.expect("expected EchHpkeContext after CH1");
            assert_eq!(ctx.seq(), 1);
            assert_eq!(ctx.config_id(), 33);
            assert_eq!(ctx.cipher_suite(), suite);
            assert!(matches!(
                outcome1,
                EchDecryptOutcome::Decrypted {
                    inner_sni: Some(ref s),
                    ..
                } if s == "hrr-inner.example.com"
            ));

            // Failed open at seq=1 must NOT advance seq.
            assert!(ctx.open(b"bad-aad", &ct1).is_err());
            assert_eq!(ctx.seq(), 1);

            // CH2 after HRR (seq = 1, EMPTY enc)
            let inner2 = build_client_hello_body(
                &[],
                &[
                    (EXT_SERVER_NAME, build_sni_ext("hrr-inner-ch2.example.com")),
                    (0x0033, vec![0xde, 0xad, 0xbe, 0xef]),
                    (EXT_ENCRYPTED_CLIENT_HELLO, vec![ECH_TYPE_INNER]),
                ],
            );
            let outer2_aad = build_client_hello_body(
                &[0xaa; 32],
                &[(
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(suite, 33, &[], &vec![0u8; inner2.len() + 16]),
                )],
            );
            let ct2 = sender.seal(&outer2_aad, &inner2);
            let outer2_body = build_client_hello_body(
                &[0xaa; 32],
                &[(
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(suite, 33, &[], &ct2),
                )],
            );
            let outer2_rec =
                wrap_tls_handshake_record(&wrap_handshake_client_hello(&outer2_body).unwrap())
                    .unwrap();

            // Non-empty enc on HRR CH2 must be rejected.
            let bad_outer2_body = build_client_hello_body(
                &[0xaa; 32],
                &[(
                    EXT_ENCRYPTED_CLIENT_HELLO,
                    build_outer_ech_ext(suite, 33, &enc, &ct2),
                )],
            );
            let bad_outer2_rec =
                wrap_tls_handshake_record(&wrap_handshake_client_hello(&bad_outer2_body).unwrap())
                    .unwrap();
            assert!(
                server_cfg
                    .process_hrr_client_hello(&bad_outer2_rec, &mut ctx)
                    .is_err()
            );
            assert_eq!(ctx.seq(), 1);

            // Valid HRR CH2 with empty enc succeeds and advances seq to 2.
            let outcome2 = server_cfg
                .process_hrr_client_hello(&outer2_rec, &mut ctx)
                .unwrap();
            assert_eq!(ctx.seq(), 2);
            assert!(matches!(
                outcome2,
                EchDecryptOutcome::Decrypted {
                    inner_sni: Some(ref s),
                    ..
                } if s == "hrr-inner-ch2.example.com"
            ));
        }
    }

    #[test]
    fn accept_confirmation_and_retry_configs_extension() {
        use aws_lc_rs::hkdf::{HKDF_SHA256, HKDF_SHA384, KeyType, Salt};

        struct Len8;
        impl KeyType for Len8 {
            fn len(&self) -> usize {
                8
            }
        }

        let random = [0x37u8; 32];
        let hash256 = [0x89u8; 32];
        let hash384 = [0x9au8; 48];

        let hkdf_ref = |alg, salt_len: usize, label: &[u8], th: &[u8]| -> [u8; 8] {
            let zero = vec![0u8; salt_len];
            let prk = Salt::new(alg, &zero).extract(&random);
            let full_label_len = (6 + label.len()) as u8;
            let mut hkdf_label = Vec::new();
            hkdf_label.extend_from_slice(&8u16.to_be_bytes());
            hkdf_label.push(full_label_len);
            hkdf_label.extend_from_slice(b"tls13 ");
            hkdf_label.extend_from_slice(label);
            hkdf_label.push(th.len() as u8);
            hkdf_label.extend_from_slice(th);
            let info = [hkdf_label.as_slice()];
            let okm = prk.expand(&info, Len8).unwrap();
            let mut out = [0u8; 8];
            okm.fill(&mut out).unwrap();
            out
        };

        // SHA-256 regular + HRR match independent aws_lc_rs::hkdf reference.
        let conf256 =
            compute_accept_confirmation(&random, &hash256, EchTranscriptHash::Sha256).unwrap();
        let ref256 = hkdf_ref(HKDF_SHA256, 32, b"ech accept confirmation", &hash256);
        assert_eq!(conf256, ref256);

        let hrr256 =
            compute_hrr_accept_confirmation(&random, &hash256, EchTranscriptHash::Sha256).unwrap();
        let ref_hrr256 = hkdf_ref(HKDF_SHA256, 32, b"hrr ech accept confirmation", &hash256);
        assert_eq!(hrr256, ref_hrr256);
        assert_ne!(conf256, hrr256);

        // SHA-384 regular + HRR match independent aws_lc_rs::hkdf reference.
        let conf384 =
            compute_accept_confirmation(&random, &hash384, EchTranscriptHash::Sha384).unwrap();
        let ref384 = hkdf_ref(HKDF_SHA384, 48, b"ech accept confirmation", &hash384);
        assert_eq!(conf384, ref384);

        let hrr384 =
            compute_hrr_accept_confirmation(&random, &hash384, EchTranscriptHash::Sha384).unwrap();
        let ref_hrr384 = hkdf_ref(HKDF_SHA384, 48, b"hrr ech accept confirmation", &hash384);
        assert_eq!(hrr384, ref_hrr384);
        assert_ne!(conf384, hrr384);
        assert_ne!(conf256, conf384);

        // Sensitivity to ClientHelloInner.random and transcript_hash.
        let mut random2 = random;
        random2[0] ^= 0x01;
        assert_ne!(
            compute_accept_confirmation(&random2, &hash256, EchTranscriptHash::Sha256).unwrap(),
            conf256
        );
        let mut hash256_b = hash256;
        hash256_b[31] ^= 0x01;
        assert_ne!(
            compute_accept_confirmation(&random, &hash256_b, EchTranscriptHash::Sha256).unwrap(),
            conf256
        );

        // Wrong transcript hash length must error.
        assert!(compute_accept_confirmation(&random, &hash384, EchTranscriptHash::Sha256).is_err());
        assert!(compute_accept_confirmation(&random, &hash256, EchTranscriptHash::Sha384).is_err());
        assert!(
            compute_hrr_accept_confirmation(&random, &[0u8; 16], EchTranscriptHash::Sha256)
                .is_err()
        );

        // Verify ech_retry_configs_extension() wire encoding.
        let (sk, pk) = test_keypair();
        let raw_cfg = build_test_ech_config(9, &pk, "retry.example.com");
        let list = build_test_ech_config_list(&[raw_cfg]);
        let server_cfg = EchServerConfig::from_config_list_and_key(&list, &sk).unwrap();
        let ext = server_cfg.ech_retry_configs_extension();
        assert_eq!(
            u16::from_be_bytes([ext[0], ext[1]]),
            EXT_ENCRYPTED_CLIENT_HELLO
        );
        assert_eq!(u16::from_be_bytes([ext[2], ext[3]]) as usize, list.len());
        assert_eq!(&ext[4..], list.as_slice());
        assert_eq!(parse_ech_config_list(&ext[4..]).unwrap().len(), 1);
    }
}
