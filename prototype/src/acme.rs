//! Built-in multi-provider ACME TLS certificate issuance and automatic renewal.
//!
//! Supports:
//! - `certbot` CLI runner (default provider)
//! - Pure-Rust ACME v2 client for Let's Encrypt (prod & staging), ZeroSSL,
//!   Google Trust Services, Buypass, and custom ACME directories.
//! - Challenges: `http-01` (temporary listener), `dns-01` (Cloudflare,
//!   DigitalOcean, Porkbun, Hetzner, Webhook), and `tls-alpn-01`.
//! - External Account Binding (EAB) via HS256 for ZeroSSL / Google Trust Services.
//! - Optional email: when omitted or empty/whitespace, email registration is
//!   skipped completely (`--register-unsafely-without-email` for certbot, no
//!   `mailto:` contact for ACME v2).
//!
//! **Graceful degradation invariant:** Issuance or renewal failure MUST NEVER
//! crash or abort core startup. Errors are logged via `crate::log::error` and
//! the core continues serving any existing (or temporary fallback) certificate.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::cert_reload::ReloadableTlsAcceptor;
use crate::tls_stream::TlsStream;

const LOG_TAG: &str = "transport/internet/tls/acme";
const DEFAULT_RENEW_BEFORE_DAYS: u32 = 7;
const RENEWAL_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP01_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_ALPN01_CONN_TIMEOUT: Duration = Duration::from_secs(5);
const CERTBOT_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP01_REQUEST_BYTES: usize = 8 * 1024;
const MAX_BAD_NONCE_RETRIES: usize = 3;
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const MIN_POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(30);
const ACME_BAD_NONCE_ERROR: &str = "urn:ietf:params:acme:error:badNonce";
const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static ACME_TLS_CACHE: OnceLock<Arc<ClientConfig>> = OnceLock::new();

fn default_acme_provider() -> String {
    "certbot".to_owned()
}

fn default_renew_before_days() -> u32 {
    DEFAULT_RENEW_BEFORE_DAYS
}

fn default_acme_challenge() -> String {
    "http-01".to_owned()
}

/// Configuration for `tlsSettings.acme`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcmeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_acme_provider")]
    pub provider: String,
    #[serde(default)]
    pub directory_url: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default = "default_renew_before_days")]
    pub renew_before_days: u32,
    #[serde(default = "default_acme_challenge")]
    pub challenge: String,
    #[serde(default)]
    pub dns_provider: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_email: Option<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub eab_kid: Option<String>,
    #[serde(default)]
    pub eab_hmac_key: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cert_dir: Option<String>,
    #[serde(default)]
    pub certbot_extra_args: Vec<String>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_acme_provider(),
            directory_url: None,
            email: None,
            renew_before_days: default_renew_before_days(),
            challenge: default_acme_challenge(),
            dns_provider: None,
            api_token: None,
            api_key: None,
            api_email: None,
            webhook_url: None,
            eab_kid: None,
            eab_hmac_key: None,
            domains: Vec::new(),
            cert_dir: None,
            certbot_extra_args: Vec::new(),
        }
    }
}

impl AcmeConfig {
    /// Returns the trimmed email if present and non-empty, or `None` when
    /// email registration should be skipped completely.
    pub fn normalized_email(&self) -> Option<&str> {
        self.email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Resolves the directory URL for ACME v2 providers, or `None` when using `certbot`.
    pub fn resolve_directory_url(&self) -> Result<Option<String>> {
        let override_url = self
            .directory_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        match self.provider.trim().to_ascii_lowercase().as_str() {
            "certbot" => Ok(override_url),
            "letsencrypt" => Ok(Some(override_url.unwrap_or_else(|| {
                "https://acme-v02.api.letsencrypt.org/directory".to_owned()
            }))),
            "letsencrypt-staging" => Ok(Some(override_url.unwrap_or_else(|| {
                "https://acme-staging-v02.api.letsencrypt.org/directory".to_owned()
            }))),
            "zerossl" => {
                Ok(Some(override_url.unwrap_or_else(|| {
                    "https://acme.zerossl.com/v2/DV90".to_owned()
                })))
            }
            "google" => Ok(Some(override_url.unwrap_or_else(|| {
                "https://dv.acme-v02.api.pki.goog/directory".to_owned()
            }))),
            "buypass" => {
                Ok(Some(override_url.unwrap_or_else(|| {
                    "https://api.buypass.com/acme/directory".to_owned()
                })))
            }
            "custom" => {
                let url = override_url
                    .context("tlsSettings.acme.directoryUrl is required for provider \"custom\"")?;
                Ok(Some(url))
            }
            other => bail!("unsupported ACME provider {other:?}"),
        }
    }

    /// Resolves the default `(cert_path, key_path)` when `tlsSettings.certificates`
    /// does not explicitly provide file paths.
    pub fn default_cert_paths(&self) -> (PathBuf, PathBuf) {
        let base = if let Some(dir) = self
            .cert_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            PathBuf::from(dir)
        } else {
            let primary = self
                .domains
                .iter()
                .map(|d| d.trim().replace('*', "_wildcard"))
                .find(|d| !d.is_empty())
                .unwrap_or_else(|| "default".to_owned());
            PathBuf::from("/etc/xrust/acme").join(primary)
        };
        (base.join("fullchain.pem"), base.join("privkey.pem"))
    }
}

fn normalized_domains(domains: &[String]) -> Vec<String> {
    domains
        .iter()
        .map(|d| d.trim())
        .filter(|d| !d.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Computes remaining whole days until the leaf certificate's X.509 `notAfter`
/// timestamp relative to `now`. Negative values indicate an already-expired cert.
pub fn cert_remaining_days_from_pem(pem_bytes: &[u8], now: SystemTime) -> Result<i64> {
    let blocks = pem::parse_many(pem_bytes).context("parse certificate PEM")?;
    let cert_block = blocks
        .iter()
        .find(|b| b.tag() == "CERTIFICATE")
        .context("no CERTIFICATE block found in PEM")?;
    let (_, cert) = x509_parser::parse_x509_certificate(cert_block.contents())
        .map_err(|e| anyhow!("parse X.509 certificate: {e}"))?;
    let not_after = cert.validity().not_after.timestamp();
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let diff = not_after - now_secs;
    Ok(diff.div_euclid(86_400))
}

/// Reads `cert_path` and returns remaining days until expiry, or `Ok(None)` if
/// the file does not exist.
pub fn cert_remaining_days(cert_path: &Path) -> Result<Option<i64>> {
    if !cert_path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(cert_path)
        .with_context(|| format!("read certificate {}", cert_path.display()))?;
    let days = cert_remaining_days_from_pem(&bytes, SystemTime::now())?;
    Ok(Some(days))
}

/// Returns `true` if `cert_path` is missing, unreadable/invalid, or expires in
/// fewer than `renew_before_days` days.
pub fn needs_renewal(cert_path: &Path, renew_before_days: u32) -> bool {
    match cert_remaining_days(cert_path) {
        Ok(Some(days)) => days < renew_before_days as i64,
        Ok(None) => true,
        Err(err) => {
            crate::log::warn(
                LOG_TAG,
                &format!(
                    "unable to parse existing certificate {} ({err:#}); scheduling renewal",
                    cert_path.display()
                ),
            );
            true
        }
    }
}

/// Checks certificate expiry and, if needed, attempts issuance/renewal.
///
/// **Never crashes or returns an error to abort startup.** Logs an Xray-style
/// `[Error]` on any failure and returns `false`. Returns `true` only when a
/// new certificate was successfully written to disk.
pub async fn ensure_certificate_graceful(
    config: &AcmeConfig,
    cert_path: &Path,
    key_path: &Path,
) -> bool {
    if !config.enabled {
        return false;
    }
    let cert_path_owned = cert_path.to_path_buf();
    let renew_before_days = config.renew_before_days;
    let should_renew =
        tokio::task::spawn_blocking(move || needs_renewal(&cert_path_owned, renew_before_days))
            .await
            .unwrap_or(true);
    if !should_renew {
        return false;
    }
    match issue_certificate(config, cert_path, key_path).await {
        Ok(()) => {
            crate::log::info(
                LOG_TAG,
                &format!(
                    "ACME certificate issued/renewed successfully for {:?} -> {}",
                    config.domains,
                    cert_path.display()
                ),
            );
            true
        }
        Err(err) => {
            crate::log::error(
                LOG_TAG,
                &format!(
                    "ACME certificate issuance/renewal failed (provider={}): {err:#}; continuing gracefully",
                    config.provider
                ),
            );
            false
        }
    }
}

async fn reload_acceptor_with_logging(
    acceptor: &std::sync::Weak<ReloadableTlsAcceptor>,
    cert_path: &Path,
) -> bool {
    let Some(acc) = acceptor.upgrade() else {
        return false;
    };
    let cert_display = cert_path.display().to_string();
    match tokio::task::spawn_blocking(move || acc.reload_now()).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            crate::log::warn(
                LOG_TAG,
                &format!(
                    "failed to hot-reload TLS certificate from {cert_display} after ACME renewal: {err:#}"
                ),
            );
        }
        Err(join_err) => {
            crate::log::warn(
                LOG_TAG,
                &format!("TLS certificate hot-reload task panicked for {cert_display}: {join_err}"),
            );
        }
    }
    true
}

/// Spawns a background renewal loop that runs an initial asynchronous check on
/// startup/reload and then periodically checks certificate expiry, renewing when
/// remaining days < `renewBeforeDays` and hot-reloading `acceptor`.
///
/// Holds a `Weak` reference so old renewal loops exit automatically once their
/// `ReloadableTlsAcceptor` is dropped (e.g. after config reload or aborted Phase 1).
pub fn spawn_renewal_task(
    config: AcmeConfig,
    cert_path: PathBuf,
    key_path: PathBuf,
    acceptor: std::sync::Weak<ReloadableTlsAcceptor>,
) {
    tokio::spawn(async move {
        if acceptor.upgrade().is_none() {
            return;
        }
        if ensure_certificate_graceful(&config, &cert_path, &key_path).await
            && !reload_acceptor_with_logging(&acceptor, &cert_path).await
        {
            return;
        }

        let mut interval = tokio::time::interval(RENEWAL_CHECK_INTERVAL);
        // First tick fires immediately; skip it because the initial check above just ran.
        interval.tick().await;
        loop {
            interval.tick().await;
            if acceptor.upgrade().is_none() {
                return;
            }
            if ensure_certificate_graceful(&config, &cert_path, &key_path).await
                && !reload_acceptor_with_logging(&acceptor, &cert_path).await
            {
                return;
            }
        }
    });
}

/// Builds a temporary in-memory self-signed `rustls::ServerConfig` used only
/// when ACME is enabled, no certificate exists on disk yet, and initial ACME
/// issuance failed — ensuring startup never aborts.
pub fn build_fallback_self_signed_config(
    provider: &rustls::crypto::CryptoProvider,
    domains: &[String],
    alpn: &[Vec<u8>],
) -> Result<Arc<rustls::ServerConfig>> {
    let cleaned = normalized_domains(domains);
    let sans: Vec<String> = if cleaned.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        cleaned
    };
    let certified = rcgen::generate_simple_self_signed(sans)
        .context("generate temporary fallback self-signed certificate")?;
    let cert_der = certified.cert.der().clone();
    let key_der =
        rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert_der])
            .context("empty fallback cert chain")?,
    );
    let mut tls = rustls::ServerConfig::builder(Arc::new(provider.clone()))
        .with_no_client_auth()
        .with_single_cert(identity, key_der)
        .context("build fallback self-signed ServerConfig")?;
    tls.alpn_protocols = alpn.iter().map(|p| p.clone().into()).collect();
    Ok(Arc::new(tls))
}

/// Issues or renews a certificate using the configured provider.
pub async fn issue_certificate(
    config: &AcmeConfig,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    ensure!(
        !normalized_domains(&config.domains).is_empty(),
        "tlsSettings.acme.domains must contain at least one non-empty domain"
    );
    if config.provider.trim().eq_ignore_ascii_case("certbot") {
        run_certbot_issuance(config, cert_path, key_path).await
    } else {
        let directory_url = config
            .resolve_directory_url()?
            .context("missing ACME directory URL")?;
        run_acme_v2_issuance(config, &directory_url, cert_path, key_path).await
    }
}

fn certbot_extra_arg_value<'a>(extra_args: &'a [String], flag: &str) -> Option<&'a str> {
    let prefix = format!("{flag}=");
    let mut found = None;
    let mut i = 0;
    while i < extra_args.len() {
        let arg = extra_args[i].as_str();
        if let Some(val) = arg.strip_prefix(&prefix) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                found = Some(trimmed);
            }
        } else if arg == flag
            && let Some(next) = extra_args.get(i + 1)
        {
            let trimmed = next.trim();
            if !trimmed.is_empty() {
                found = Some(trimmed);
            }
            i += 1;
        }
        i += 1;
    }
    found
}

fn certbot_has_csr_flag(extra_args: &[String]) -> bool {
    extra_args
        .iter()
        .any(|arg| arg == "--csr" || arg.starts_with("--csr="))
}

fn certbot_cert_name(config: &AcmeConfig) -> String {
    if let Some(explicit) = certbot_extra_arg_value(&config.certbot_extra_args, "--cert-name") {
        return explicit.to_owned();
    }
    let raw = normalized_domains(&config.domains)
        .into_iter()
        .next()
        .unwrap_or_default();
    let replaced = if let Some(rest) = raw.strip_prefix("*.") {
        format!("_wildcard.{rest}")
    } else {
        raw
    };
    let mut sanitized: String = replaced
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", ".");
    }
    let trimmed = sanitized
        .trim_start_matches(['.', '-'])
        .trim_end_matches('.');
    if trimmed.is_empty() {
        "xrust-default".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn certbot_config_dir(config: &AcmeConfig) -> PathBuf {
    certbot_extra_arg_value(&config.certbot_extra_args, "--config-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/letsencrypt"))
}

fn same_existing_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn install_certbot_output(
    live_dir: &Path,
    cert_path: &Path,
    key_path: &Path,
    using_csr: bool,
) -> Result<()> {
    if using_csr {
        let cert_bytes = std::fs::read(cert_path).with_context(|| {
            format!(
                "certbot --csr finished but certificate file {} is missing or unreadable",
                cert_path.display()
            )
        })?;
        ensure!(
            !cert_bytes.is_empty(),
            "certbot --csr produced empty certificate file {}",
            cert_path.display()
        );
        let key_bytes = std::fs::read(key_path).with_context(|| {
            format!(
                "certbot --csr finished but private key file {} is missing or unreadable",
                key_path.display()
            )
        })?;
        ensure!(
            !key_bytes.is_empty(),
            "certbot --csr produced empty private key file {}",
            key_path.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }
        return Ok(());
    }

    let src_cert = live_dir.join("fullchain.pem");
    let src_key = live_dir.join("privkey.pem");
    let cert_bytes = std::fs::read(&src_cert).with_context(|| {
        format!(
            "certbot finished but expected fullchain was not found at {}",
            src_cert.display()
        )
    })?;
    ensure!(
        !cert_bytes.is_empty(),
        "certbot fullchain file {} is empty",
        src_cert.display()
    );
    let key_bytes = std::fs::read(&src_key).with_context(|| {
        format!(
            "certbot finished but expected private key was not found at {}",
            src_key.display()
        )
    })?;
    ensure!(
        !key_bytes.is_empty(),
        "certbot private key file {} is empty",
        src_key.display()
    );

    if !same_existing_path(&src_key, key_path) {
        atomic_write_file(key_path, &key_bytes, true)?;
    }
    if !same_existing_path(&src_cert, cert_path) {
        atomic_write_file(cert_path, &cert_bytes, false)?;
    }
    Ok(())
}

/// Builds the CLI arguments for `certbot certonly`.
pub fn build_certbot_args(config: &AcmeConfig, cert_path: &Path, key_path: &Path) -> Vec<String> {
    let mut args = vec![
        "certonly".to_owned(),
        "--non-interactive".to_owned(),
        "--agree-tos".to_owned(),
    ];

    if let Some(email) = config.normalized_email() {
        args.push("--email".to_owned());
        args.push(email.to_owned());
    } else {
        args.push("--register-unsafely-without-email".to_owned());
    }

    if let Some(server) = config
        .directory_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--server".to_owned());
        args.push(server.to_owned());
    }

    if let (Some(kid), Some(hmac_key)) = (
        config
            .eab_kid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        config
            .eab_hmac_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        args.push("--eab-kid".to_owned());
        args.push(kid.to_owned());
        args.push("--eab-hmac-key".to_owned());
        args.push(hmac_key.to_owned());
    }

    match config.challenge.trim().to_ascii_lowercase().as_str() {
        "dns-01" => {
            if let Some(dns) = config
                .dns_provider
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                args.push(format!("--dns-{}", dns.to_ascii_lowercase()));
            } else {
                args.push("--preferred-challenges".to_owned());
                args.push("dns".to_owned());
            }
        }
        _ => {
            args.push("--standalone".to_owned());
            args.push("--preferred-challenges".to_owned());
            args.push("http".to_owned());
        }
    }

    for domain in normalized_domains(&config.domains) {
        args.push("-d".to_owned());
        args.push(domain);
    }

    if certbot_has_csr_flag(&config.certbot_extra_args) {
        args.push("--fullchain-path".to_owned());
        args.push(cert_path.display().to_string());
        args.push("--key-path".to_owned());
        args.push(key_path.display().to_string());
    } else if certbot_extra_arg_value(&config.certbot_extra_args, "--cert-name").is_none() {
        args.push("--cert-name".to_owned());
        args.push(certbot_cert_name(config));
    }

    for extra in &config.certbot_extra_args {
        args.push(extra.clone());
    }

    args
}

async fn run_certbot_issuance(
    config: &AcmeConfig,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    match config.challenge.trim().to_ascii_lowercase().as_str() {
        "http-01" | "dns-01" => {}
        "tls-alpn-01" => {
            bail!(
                "certbot does not support the tls-alpn-01 challenge; use a pure-Rust ACME provider (\"letsencrypt\", \"letsencrypt-staging\", \"zerossl\", \"google\", \"buypass\", or \"custom\") for tls-alpn-01, or switch challenge to \"http-01\" or \"dns-01\""
            );
        }
        other => bail!("unsupported ACME challenge type {other:?} for certbot provider"),
    }
    if let Some(parent) = cert_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let args = build_certbot_args(config, cert_path, key_path);
    let child = tokio::process::Command::new("certbot").args(&args).output();
    let output = tokio::time::timeout(CERTBOT_TIMEOUT, child)
        .await
        .context("certbot timed out")?
        .context("failed to execute certbot binary")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("certbot exited with {}: {}", output.status, stderr.trim());
    }

    let using_csr = certbot_has_csr_flag(&config.certbot_extra_args);
    let live_dir = certbot_config_dir(config)
        .join("live")
        .join(certbot_cert_name(config));
    let cert_path_owned = cert_path.to_path_buf();
    let key_path_owned = key_path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        install_certbot_output(&live_dir, &cert_path_owned, &key_path_owned, using_csr)
    })
    .await
    .context("certbot certificate installation task panicked")??;
    Ok(())
}

// ============================================================================
// Pure-Rust ACME v2 Client (RFC 8555)
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeDirectory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

#[derive(Debug, Deserialize)]
struct AcmeOrder {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AcmeAuthorization {
    identifier: AcmeIdentifier,
    status: String,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Deserialize)]
struct AcmeIdentifier {
    value: String,
}

#[derive(Debug, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    challenge_type: String,
    url: String,
    token: String,
    status: String,
}

struct AcmeClient {
    directory: AcmeDirectory,
    key_pair: EcdsaKeyPair,
    jwk: Value,
    thumbprint: String,
    kid: Option<String>,
    nonce: Option<String>,
}

fn is_acme_bad_nonce(status: u16, body: &[u8]) -> bool {
    if !(400..500).contains(&status) {
        return false;
    }
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(Value::as_str)
                .map(|t| t == ACME_BAD_NONCE_ERROR)
        })
        .unwrap_or(false)
}

fn parse_retry_after(value: Option<&str>, now: SystemTime) -> Duration {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_POLL_INTERVAL;
    };
    if let Ok(secs) = raw.parse::<u64>() {
        return Duration::from_secs(secs).clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
    }
    if let Ok(target) = httpdate::parse_http_date(raw) {
        let delta = target.duration_since(now).unwrap_or(Duration::ZERO);
        return delta.clamp(MIN_POLL_INTERVAL, MAX_POLL_INTERVAL);
    }
    DEFAULT_POLL_INTERVAL
}

impl AcmeClient {
    async fn new(directory_url: &str, account_key_path: &Path) -> Result<Self> {
        let resp = http_request("GET", directory_url, &[], None).await?;
        ensure!(
            (200..300).contains(&resp.status),
            "ACME directory request to {directory_url} failed with HTTP {}",
            resp.status
        );
        let directory: AcmeDirectory =
            serde_json::from_slice(&resp.body).context("parse ACME directory JSON")?;

        let account_key_path_owned = account_key_path.to_path_buf();
        let (key_pair, jwk, thumbprint) = tokio::task::spawn_blocking(move || -> Result<_> {
            let key_pair = load_or_generate_account_key(&account_key_path_owned)?;
            let (jwk, thumbprint) = compute_jwk_and_thumbprint(&key_pair)?;
            Ok((key_pair, jwk, thumbprint))
        })
        .await
        .context("ACME account key task panicked")??;

        Ok(Self {
            directory,
            key_pair,
            jwk,
            thumbprint,
            kid: None,
            nonce: None,
        })
    }

    async fn fetch_nonce(&mut self) -> Result<String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }
        let resp = http_request("HEAD", &self.directory.new_nonce, &[], None).await?;
        ensure!(
            (200..300).contains(&resp.status),
            "ACME newNonce request failed with HTTP {}",
            resp.status
        );
        let nonce = resp
            .header("replay-nonce")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("ACME newNonce response missing Replay-Nonce header")?
            .to_owned();
        Ok(nonce)
    }

    async fn post_jws(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        use_jwk: bool,
    ) -> Result<HttpResponse> {
        let payload_b64 = match payload {
            Some(v) => URL_SAFE_NO_PAD.encode(serde_json::to_vec(v)?),
            None => String::new(), // POST-as-GET
        };
        let headers = [("Content-Type", "application/jose+json")];

        for attempt in 0..=MAX_BAD_NONCE_RETRIES {
            let nonce = self.fetch_nonce().await?;
            let protected = if use_jwk {
                json!({
                    "alg": "ES256",
                    "jwk": self.jwk,
                    "nonce": nonce,
                    "url": url,
                })
            } else {
                let kid = self
                    .kid
                    .as_deref()
                    .context("ACME account kid not initialized")?;
                json!({
                    "alg": "ES256",
                    "kid": kid,
                    "nonce": nonce,
                    "url": url,
                })
            };
            let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected)?);
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let rng = SystemRandom::new();
            let sig = self
                .key_pair
                .sign(&rng, signing_input.as_bytes())
                .map_err(|_| anyhow!("ES256 signing failed"))?;
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

            let body = serde_json::to_vec(&json!({
                "protected": protected_b64,
                "payload": payload_b64,
                "signature": sig_b64,
            }))?;
            let resp = http_request("POST", url, &headers, Some(&body)).await?;
            if let Some(next_nonce) = resp
                .header("replay-nonce")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                self.nonce = Some(next_nonce.to_owned());
            }
            if attempt < MAX_BAD_NONCE_RETRIES && is_acme_bad_nonce(resp.status, &resp.body) {
                crate::log::debug(
                    LOG_TAG,
                    &format!(
                        "ACME server returned badNonce for {url} (attempt {}/{}); retrying with fresh nonce",
                        attempt + 1,
                        MAX_BAD_NONCE_RETRIES + 1
                    ),
                );
                continue;
            }
            return Ok(resp);
        }
        unreachable!("post_jws loop always returns on final attempt")
    }

    async fn register_account(&mut self, config: &AcmeConfig) -> Result<()> {
        let url = self.directory.new_account.clone();
        let eab_creds = match (
            config
                .eab_kid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            config
                .eab_hmac_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            (Some(kid), Some(hmac_key)) => Some((kid, hmac_key)),
            _ => None,
        };

        // RFC 8555 §7.3.1: when EAB is configured, look up an existing account
        // first so renewals reuse the persisted account key without re-sending
        // single-use EAB credentials.
        if eab_creds.is_some() {
            let probe_payload = json!({ "onlyReturnExisting": true });
            let probe_resp = self.post_jws(&url, Some(&probe_payload), true).await?;
            if (200..300).contains(&probe_resp.status)
                && let Some(kid) = probe_resp.header("location")
            {
                self.kid = Some(kid.to_owned());
                return Ok(());
            }
        }

        let mut payload = serde_json::Map::new();
        payload.insert("termsOfServiceAgreed".to_owned(), Value::Bool(true));

        // Skip email completely when None or empty/whitespace.
        if let Some(email) = config.normalized_email() {
            payload.insert("contact".to_owned(), json!([format!("mailto:{email}")]));
        }

        if let Some((eab_kid, eab_hmac_key)) = eab_creds {
            let eab = build_eab_jws(eab_kid, eab_hmac_key, &url, &self.jwk)?;
            payload.insert("externalAccountBinding".to_owned(), eab);
        }

        let resp = self
            .post_jws(&url, Some(&Value::Object(payload)), true)
            .await?;
        ensure!(
            (200..300).contains(&resp.status),
            "ACME newAccount failed with HTTP {}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        let kid = resp
            .header("location")
            .context("ACME newAccount response missing Location header")?
            .to_owned();
        self.kid = Some(kid);
        Ok(())
    }
}

fn build_eab_jws(
    eab_kid: &str,
    eab_hmac_key_b64: &str,
    new_account_url: &str,
    account_jwk: &Value,
) -> Result<Value> {
    let key_bytes = URL_SAFE_NO_PAD
        .decode(eab_hmac_key_b64.trim_end_matches('='))
        .context("decode EAB HMAC key (expected base64url)")?;
    let protected = json!({
        "alg": "HS256",
        "kid": eab_kid,
        "url": new_account_url,
    });
    let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected)?);
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(account_jwk)?);
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    let tag = hmac::sign(&key, signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(tag.as_ref());
    Ok(json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    }))
}

fn load_or_generate_account_key(path: &Path) -> Result<EcdsaKeyPair> {
    if path.exists() {
        let pem_bytes = std::fs::read(path)
            .with_context(|| format!("read ACME account key {}", path.display()))?;
        let parsed = pem::parse(&pem_bytes).context("parse ACME account key PEM")?;
        return EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, parsed.contents())
            .map_err(|_| anyhow!("invalid PKCS#8 ECDSA P-256 ACME account key"));
    }
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| anyhow!("generate ACME account key"))?;
    let pem_str = pem::encode(&pem::Pem::new("PRIVATE KEY", doc.as_ref()));
    let _ = atomic_write_file(path, pem_str.as_bytes(), true);
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref())
        .map_err(|_| anyhow!("parse generated ACME account key"))
}

fn compute_jwk_and_thumbprint(key_pair: &EcdsaKeyPair) -> Result<(Value, String)> {
    let pub_bytes = key_pair.public_key().as_ref();
    ensure!(
        pub_bytes.len() == 65 && pub_bytes[0] == 0x04,
        "expected uncompressed P-256 public key"
    );
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    // RFC 7638 canonical JSON order: crv, kty, x, y
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let thumbprint = URL_SAFE_NO_PAD.encode(digest::digest(&SHA256, canonical.as_bytes()).as_ref());
    let jwk = json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y,
    });
    Ok((jwk, thumbprint))
}

fn generate_domain_key_and_csr(domains: &[String]) -> Result<(String, String)> {
    let clean_domains = normalized_domains(domains);
    ensure!(
        !clean_domains.is_empty(),
        "tlsSettings.acme.domains must contain at least one non-empty domain"
    );
    let mut csr_params =
        rcgen::CertificateParams::new(clean_domains).context("build CSR parameters")?;
    csr_params.distinguished_name = rcgen::DistinguishedName::new();
    let domain_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .context("generate domain ECDSA P-256 key")?;
    let csr = csr_params
        .serialize_request(&domain_key)
        .context("serialize CSR")?;
    let csr_b64 = URL_SAFE_NO_PAD.encode(csr.der());
    let key_pem = domain_key.serialize_pem();
    Ok((key_pem, csr_b64))
}

fn build_tls_alpn01_identity(
    domain: &str,
    key_auth: &str,
) -> Result<(Vec<u8>, Arc<rustls::ServerConfig>)> {
    let clean_domain = domain.trim();
    ensure!(
        !clean_domain.is_empty(),
        "TLS-ALPN-01 challenge domain must not be empty"
    );
    let sha_digest = digest::digest(&SHA256, key_auth.as_bytes());
    let mut params = rcgen::CertificateParams::new(vec![clean_domain.to_owned()])
        .context("build TLS-ALPN-01 certificate parameters")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(
            sha_digest.as_ref(),
        ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .context("generate ephemeral TLS-ALPN-01 ECDSA P-256 key")?;
    let cert = params
        .self_signed(&key)
        .context("self-sign TLS-ALPN-01 validation certificate")?;
    let cert_der_bytes = cert.der().as_ref().to_vec();
    let cert_der = cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let identity = Arc::new(
        rustls::crypto::Identity::from_cert_chain(vec![cert_der])
            .context("empty TLS-ALPN-01 cert chain")?,
    );
    let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .context("load ephemeral TLS-ALPN-01 private key")?;
    // RFC 8737 requires `id-pe-acmeIdentifier` (1.3.6.1.5.5.7.1.31) to be marked
    // critical; webpki's `ParsedCertificate` rejects unknown critical extensions
    // inside `with_single_cert`, so construct `Credentials::new_unchecked`.
    let credentials = rustls::crypto::Credentials::new_unchecked(identity, signing_key);
    let mut tls = rustls::ServerConfig::builder(provider)
        .with_no_client_auth()
        .with_server_credential_resolver(Arc::new(rustls::crypto::SingleCredential::from(
            credentials,
        )))
        .context("build TLS-ALPN-01 ServerConfig")?;
    tls.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec().into()];
    Ok((cert_der_bytes, Arc::new(tls)))
}

async fn trigger_challenge(client: &mut AcmeClient, challenge_url: &str) -> Result<Duration> {
    let resp = client
        .post_jws(challenge_url, Some(&json!({})), false)
        .await?;
    ensure!(
        (200..300).contains(&resp.status),
        "ACME challenge trigger failed with HTTP {}: {}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    Ok(parse_retry_after(
        resp.header("retry-after"),
        SystemTime::now(),
    ))
}

async fn run_acme_v2_issuance(
    config: &AcmeConfig,
    directory_url: &str,
    cert_path: &Path,
    key_path: &Path,
) -> Result<()> {
    let domains = normalized_domains(&config.domains);
    ensure!(
        !domains.is_empty(),
        "tlsSettings.acme.domains must contain at least one non-empty domain"
    );

    let account_key_path = cert_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("acme_account.key");

    let mut client = AcmeClient::new(directory_url, &account_key_path).await?;
    client.register_account(config).await?;

    // Create new order
    let identifiers: Vec<Value> = domains
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    let new_order_url = client.directory.new_order.clone();
    let order_resp = client
        .post_jws(
            &new_order_url,
            Some(&json!({"identifiers": identifiers})),
            false,
        )
        .await?;
    ensure!(
        (200..300).contains(&order_resp.status),
        "ACME newOrder failed with HTTP {}: {}",
        order_resp.status,
        String::from_utf8_lossy(&order_resp.body)
    );
    let order_url = order_resp
        .header("location")
        .context("ACME newOrder missing Location header")?
        .to_owned();
    let order: AcmeOrder =
        serde_json::from_slice(&order_resp.body).context("parse ACME order JSON")?;
    ensure!(
        order.status != "invalid",
        "ACME newOrder returned status invalid"
    );

    let (domain_key_pem, cert_url) = if order.status == "valid" {
        let cert_url = match order.certificate {
            Some(url) => url,
            None => poll_order_for_cert(&mut client, &order_url, DEFAULT_POLL_INTERVAL).await?,
        };
        (None, cert_url)
    } else {
        let desired_challenge = config.challenge.trim().to_ascii_lowercase();

        for authz_url in &order.authorizations {
            let authz_resp = client.post_jws(authz_url, None, false).await?;
            ensure!(
                (200..300).contains(&authz_resp.status),
                "ACME authorization fetch failed with HTTP {}: {}",
                authz_resp.status,
                String::from_utf8_lossy(&authz_resp.body)
            );
            let authz: AcmeAuthorization =
                serde_json::from_slice(&authz_resp.body).context("parse ACME authorization")?;
            if authz.status == "valid" {
                continue;
            }
            let challenge = authz
                .challenges
                .iter()
                .find(|c| c.challenge_type == desired_challenge)
                .with_context(|| {
                    format!(
                        "ACME server did not offer {desired_challenge:?} challenge for {}",
                        authz.identifier.value
                    )
                })?;
            if challenge.status == "valid" {
                continue;
            }
            let key_auth = format!("{}.{}", challenge.token, client.thumbprint);

            match desired_challenge.as_str() {
                "http-01" => {
                    let (stop_tx, stop_rx) = oneshot::channel::<()>();
                    let token = challenge.token.clone();
                    let ka = key_auth.clone();
                    let listener = TcpListener::bind("0.0.0.0:80")
                        .await
                        .context("bind temporary HTTP-01 listener on 0.0.0.0:80")?;
                    let server_task =
                        tokio::spawn(serve_http01_challenge(listener, token, ka, stop_rx));
                    let trigger_res = trigger_challenge(&mut client, &challenge.url).await;
                    let poll_res = match &trigger_res {
                        Ok(retry_after) => {
                            poll_authorization(&mut client, authz_url, *retry_after).await
                        }
                        Err(_) => Ok(()),
                    };
                    let _ = stop_tx.send(());
                    let _ = server_task.await;
                    trigger_res?;
                    poll_res?;
                }
                "dns-01" => {
                    let txt_value = URL_SAFE_NO_PAD
                        .encode(digest::digest(&SHA256, key_auth.as_bytes()).as_ref());
                    let record_id =
                        dns01_present(config, &authz.identifier.value, &txt_value).await?;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    let trigger_res = trigger_challenge(&mut client, &challenge.url).await;
                    let poll_res = match &trigger_res {
                        Ok(retry_after) => {
                            poll_authorization(&mut client, authz_url, *retry_after).await
                        }
                        Err(_) => Ok(()),
                    };
                    let _ = dns01_cleanup(config, &authz.identifier.value, &txt_value, &record_id)
                        .await;
                    trigger_res?;
                    poll_res?;
                }
                "tls-alpn-01" => {
                    let identifier = authz.identifier.value.clone();
                    let ka = key_auth.clone();
                    let (_, tls_cfg) = tokio::task::spawn_blocking(move || {
                        build_tls_alpn01_identity(&identifier, &ka)
                    })
                    .await
                    .context("TLS-ALPN-01 certificate generation task panicked")??;
                    let (stop_tx, stop_rx) = oneshot::channel::<()>();
                    let listener = TcpListener::bind("0.0.0.0:443").await.context(
                        "bind temporary TLS-ALPN-01 listener on 0.0.0.0:443 (port 443 must be free)",
                    )?;
                    let server_task =
                        tokio::spawn(serve_tls_alpn01_challenge(listener, tls_cfg, stop_rx));
                    let trigger_res = trigger_challenge(&mut client, &challenge.url).await;
                    let poll_res = match &trigger_res {
                        Ok(retry_after) => {
                            poll_authorization(&mut client, authz_url, *retry_after).await
                        }
                        Err(_) => Ok(()),
                    };
                    let _ = stop_tx.send(());
                    let _ = server_task.await;
                    trigger_res?;
                    poll_res?;
                }
                other => bail!("unsupported ACME challenge type {other:?}"),
            }
        }

        // Generate domain key + CSR via rcgen off the async worker threads
        let csr_domains = domains.clone();
        let (domain_key_pem, csr_b64) =
            tokio::task::spawn_blocking(move || generate_domain_key_and_csr(&csr_domains))
                .await
                .context("domain key and CSR generation task panicked")??;

        // Finalize order
        let fin_resp = client
            .post_jws(&order.finalize, Some(&json!({"csr": csr_b64})), false)
            .await?;
        ensure!(
            (200..300).contains(&fin_resp.status),
            "ACME finalize failed with HTTP {}: {}",
            fin_resp.status,
            String::from_utf8_lossy(&fin_resp.body)
        );
        let fin_retry = parse_retry_after(fin_resp.header("retry-after"), SystemTime::now());
        let cert_url = match serde_json::from_slice::<AcmeOrder>(&fin_resp.body).ok() {
            Some(ord) if ord.status == "valid" && ord.certificate.is_some() => {
                ord.certificate.unwrap()
            }
            Some(ord) if ord.status == "invalid" => {
                bail!("ACME order became invalid during finalize");
            }
            _ => poll_order_for_cert(&mut client, &order_url, fin_retry).await?,
        };
        (Some(domain_key_pem), cert_url)
    };

    // Download certificate chain
    let cert_resp = client.post_jws(&cert_url, None, false).await?;
    ensure!(
        (200..300).contains(&cert_resp.status),
        "ACME certificate download failed with HTTP {}: {}",
        cert_resp.status,
        String::from_utf8_lossy(&cert_resp.body)
    );

    let key_path_owned = key_path.to_path_buf();
    let cert_path_owned = cert_path.to_path_buf();
    let cert_bytes = cert_resp.body;
    tokio::task::spawn_blocking(move || -> Result<()> {
        if let Some(key_pem) = domain_key_pem {
            atomic_write_file(&key_path_owned, key_pem.as_bytes(), true)?;
        }
        atomic_write_file(&cert_path_owned, &cert_bytes, false)?;
        Ok(())
    })
    .await
    .context("certificate write task panicked")??;
    Ok(())
}

async fn poll_authorization(
    client: &mut AcmeClient,
    authz_url: &str,
    initial_delay: Duration,
) -> Result<()> {
    let mut delay = initial_delay;
    for _ in 0..30 {
        tokio::time::sleep(delay).await;
        let resp = client.post_jws(authz_url, None, false).await?;
        ensure!(
            (200..300).contains(&resp.status),
            "ACME authorization poll failed with HTTP {}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        delay = parse_retry_after(resp.header("retry-after"), SystemTime::now());
        let authz: AcmeAuthorization =
            serde_json::from_slice(&resp.body).context("parse polled ACME authorization")?;
        match authz.status.as_str() {
            "valid" => return Ok(()),
            "invalid" | "revoked" | "expired" => {
                bail!("ACME authorization failed with status {}", authz.status);
            }
            _ => continue,
        }
    }
    bail!("timed out waiting for ACME authorization to become valid")
}

async fn poll_order_for_cert(
    client: &mut AcmeClient,
    order_url: &str,
    initial_delay: Duration,
) -> Result<String> {
    let mut delay = initial_delay;
    for _ in 0..30 {
        tokio::time::sleep(delay).await;
        let resp = client.post_jws(order_url, None, false).await?;
        ensure!(
            (200..300).contains(&resp.status),
            "ACME order poll failed with HTTP {}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        delay = parse_retry_after(resp.header("retry-after"), SystemTime::now());
        let order: AcmeOrder =
            serde_json::from_slice(&resp.body).context("parse polled ACME order")?;
        if order.status == "valid"
            && let Some(cert_url) = order.certificate
        {
            return Ok(cert_url);
        }
        if order.status == "invalid" {
            bail!("ACME order became invalid");
        }
    }
    bail!("timed out waiting for ACME order certificate URL")
}

fn http01_request_matches(raw_req: &[u8], expected_path: &str) -> bool {
    let Some(line_end) = raw_req.windows(2).position(|w| w == b"\r\n") else {
        return false;
    };
    let Ok(request_line) = std::str::from_utf8(&raw_req[..line_end]) else {
        return false;
    };
    let mut parts = request_line.split(' ');
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(target) = parts.next() else {
        return false;
    };
    let Some(version) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    method == "GET" && target == expected_path && version.starts_with("HTTP/") && version.len() > 5
}

async fn handle_http01_connection<S>(mut stream: S, expected_path: &str, key_auth: &str)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    while buf.len() < MAX_HTTP01_REQUEST_BYTES {
        let to_read = (MAX_HTTP01_REQUEST_BYTES - buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]).await {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let resp = if http01_request_matches(&buf, expected_path) {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            key_auth.len(),
            key_auth
        )
    } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
    };
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn serve_http01_challenge(
    listener: TcpListener,
    token: String,
    key_auth: String,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let expected_path = format!("/.well-known/acme-challenge/{token}");
    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { break };
                let path = expected_path.clone();
                let body = key_auth.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        HTTP01_CONN_TIMEOUT,
                        handle_http01_connection(stream, &path, &body),
                    )
                    .await;
                });
            }
        }
    }
}

async fn serve_tls_alpn01_challenge(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { break };
                let cfg = Arc::clone(&tls_config);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(TLS_ALPN01_CONN_TIMEOUT, async move {
                        if let Ok(mut tls) =
                            TlsStream::accept_masked(stream, cfg, Vec::new(), None).await
                        {
                            let _ = tls.shutdown().await;
                        }
                    })
                    .await;
                });
            }
        }
    }
}

// ============================================================================
// DNS-01 Provider Adapters (Cloudflare, DigitalOcean, Porkbun, Hetzner, Webhook)
// ============================================================================

fn root_domain(domain: &str) -> String {
    let trimmed = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 2 {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        trimmed.to_owned()
    }
}

/// Generates DNS zone candidates by walking domain labels from most-specific
/// down to the 2-label root (e.g. `a.b.example.co.uk` ->
/// `["a.b.example.co.uk", "b.example.co.uk", "example.co.uk", "co.uk"]`).
fn zone_candidates(domain: &str) -> Vec<String> {
    let trimmed = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let parts: Vec<&str> = trimmed.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return Vec::new();
    }
    if parts.len() <= 2 {
        return vec![parts.join(".")];
    }
    (0..=parts.len() - 2)
        .map(|start| parts[start..].join("."))
        .collect()
}

async fn dns01_present(config: &AcmeConfig, domain: &str, txt_value: &str) -> Result<String> {
    let provider = config
        .dns_provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("tlsSettings.acme.dnsProvider is required for dns-01 challenge")?
        .to_ascii_lowercase();
    let clean_domain = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    let fqdn = format!("_acme-challenge.{clean_domain}");
    let candidates = zone_candidates(domain);

    match provider.as_str() {
        "cloudflare" => {
            let mut auth_headers: Vec<(&str, String)> = Vec::new();
            if let Some(token) = config.api_token.as_deref().filter(|s| !s.is_empty()) {
                auth_headers.push(("Authorization", format!("Bearer {token}")));
            } else if let (Some(key), Some(email)) = (
                config.api_key.as_deref().filter(|s| !s.is_empty()),
                config.api_email.as_deref().filter(|s| !s.is_empty()),
            ) {
                auth_headers.push(("X-Auth-Key", key.to_owned()));
                auth_headers.push(("X-Auth-Email", email.to_owned()));
            } else {
                bail!("cloudflare DNS-01 requires apiToken or apiKey+apiEmail");
            }
            let hdr_refs: Vec<(&str, &str)> =
                auth_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let mut found_zone_id: Option<String> = None;
            for candidate in &candidates {
                let zone_url =
                    format!("https://api.cloudflare.com/client/v4/zones?name={candidate}");
                let zresp = http_request("GET", &zone_url, &hdr_refs, None).await?;
                if !(200..300).contains(&zresp.status) {
                    continue;
                }
                if let Ok(zjson) = serde_json::from_slice::<Value>(&zresp.body)
                    && let Some(id) = zjson["result"][0]["id"].as_str()
                    && !id.is_empty()
                {
                    found_zone_id = Some(id.to_owned());
                    break;
                }
            }
            let zone_id =
                found_zone_id.with_context(|| format!("cloudflare zone not found for {domain}"))?;
            let create_url =
                format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
            let body = serde_json::to_vec(&json!({
                "type": "TXT",
                "name": fqdn,
                "content": txt_value,
                "ttl": 120
            }))?;
            let mut post_hdrs = hdr_refs;
            post_hdrs.push(("Content-Type", "application/json"));
            let cresp = http_request("POST", &create_url, &post_hdrs, Some(&body)).await?;
            let cjson: Value = serde_json::from_slice(&cresp.body)?;
            let rec_id = cjson["result"]["id"]
                .as_str()
                .context("cloudflare TXT record creation failed")?;
            Ok(format!("{zone_id}:{rec_id}"))
        }
        "digitalocean" => {
            let token = config
                .api_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .context("digitalocean DNS-01 requires apiToken")?;
            let auth = format!("Bearer {token}");
            let mut found_zone: Option<String> = None;
            for candidate in &candidates {
                let zone_url = format!("https://api.digitalocean.com/v2/domains/{candidate}");
                let zresp =
                    http_request("GET", &zone_url, &[("Authorization", auth.as_str())], None)
                        .await?;
                if (200..300).contains(&zresp.status) {
                    found_zone = Some(candidate.clone());
                    break;
                }
            }
            let zone_name =
                found_zone.with_context(|| format!("digitalocean zone not found for {domain}"))?;
            let url = format!("https://api.digitalocean.com/v2/domains/{zone_name}/records");
            let rel_name = fqdn
                .strip_suffix(&format!(".{zone_name}"))
                .unwrap_or("_acme-challenge");
            let body = serde_json::to_vec(&json!({
                "type": "TXT",
                "name": rel_name,
                "data": txt_value,
                "ttl": 60
            }))?;
            let hdrs = [
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ];
            let resp = http_request("POST", &url, &hdrs, Some(&body)).await?;
            let j: Value = serde_json::from_slice(&resp.body)?;
            let id = j["domain_record"]["id"]
                .as_u64()
                .context("digitalocean TXT record creation failed")?;
            Ok(format!("{zone_name}:{id}"))
        }
        "porkbun" => {
            let api_key = config
                .api_key
                .as_deref()
                .filter(|s| !s.is_empty())
                .context("porkbun DNS-01 requires apiKey")?;
            let secret = config
                .api_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .context("porkbun DNS-01 requires apiToken (secretapikey)")?;
            let hdrs = [("Content-Type", "application/json")];
            let auth_body = serde_json::to_vec(&json!({
                "apikey": api_key,
                "secretapikey": secret,
            }))?;
            let mut found_zone: Option<String> = None;
            for candidate in &candidates {
                let zone_url =
                    format!("https://api.porkbun.com/api/json/v3/dns/retrieve/{candidate}");
                let zresp = http_request("POST", &zone_url, &hdrs, Some(&auth_body)).await?;
                if !(200..300).contains(&zresp.status) {
                    continue;
                }
                if let Ok(zj) = serde_json::from_slice::<Value>(&zresp.body)
                    && zj["status"]
                        .as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("SUCCESS"))
                {
                    found_zone = Some(candidate.clone());
                    break;
                }
            }
            let zone_name =
                found_zone.with_context(|| format!("porkbun zone not found for {domain}"))?;
            let rel_name = fqdn
                .strip_suffix(&format!(".{zone_name}"))
                .unwrap_or("_acme-challenge");
            let url = format!("https://api.porkbun.com/api/json/v3/dns/create/{zone_name}");
            let body = serde_json::to_vec(&json!({
                "apikey": api_key,
                "secretapikey": secret,
                "name": rel_name,
                "type": "TXT",
                "content": txt_value,
                "ttl": "600"
            }))?;
            let resp = http_request("POST", &url, &hdrs, Some(&body)).await?;
            let j: Value = serde_json::from_slice(&resp.body)?;
            let id = j["id"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| j["id"].as_u64().map(|n| n.to_string()))
                .context("porkbun TXT record creation failed")?;
            Ok(format!("{zone_name}:{id}"))
        }
        "hetzner" => {
            let token = config
                .api_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .context("hetzner DNS-01 requires apiToken")?;
            let hdrs = [("Auth-API-Token", token)];
            let mut found_zone: Option<(String, String)> = None;
            for candidate in &candidates {
                let zurl = format!("https://dns.hetzner.com/api/v1/zones?name={candidate}");
                let zresp = http_request("GET", &zurl, &hdrs, None).await?;
                if !(200..300).contains(&zresp.status) {
                    continue;
                }
                if let Ok(zj) = serde_json::from_slice::<Value>(&zresp.body)
                    && let Some(id) = zj["zones"][0]["id"].as_str()
                    && !id.is_empty()
                {
                    found_zone = Some((id.to_owned(), candidate.clone()));
                    break;
                }
            }
            let (zone_id, zone_name) =
                found_zone.with_context(|| format!("hetzner zone not found for {domain}"))?;
            let rel_name = fqdn
                .strip_suffix(&format!(".{zone_name}"))
                .unwrap_or("_acme-challenge");
            let body = serde_json::to_vec(&json!({
                "zone_id": zone_id,
                "type": "TXT",
                "name": rel_name,
                "value": txt_value,
                "ttl": 60
            }))?;
            let post_hdrs = [
                ("Auth-API-Token", token),
                ("Content-Type", "application/json"),
            ];
            let cresp = http_request(
                "POST",
                "https://dns.hetzner.com/api/v1/records",
                &post_hdrs,
                Some(&body),
            )
            .await?;
            let cj: Value = serde_json::from_slice(&cresp.body)?;
            let rec_id = cj["record"]["id"]
                .as_str()
                .context("hetzner TXT record creation failed")?;
            Ok(rec_id.to_owned())
        }
        "webhook" => {
            let url = config
                .webhook_url
                .as_deref()
                .filter(|s| !s.is_empty())
                .context("webhook DNS-01 requires webhookUrl")?;
            let body = serde_json::to_vec(&json!({
                "action": "present",
                "domain": domain,
                "fqdn": fqdn,
                "value": txt_value,
            }))?;
            let auth = config
                .api_token
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|t| format!("Bearer {t}"));
            let mut hdrs = vec![("Content-Type", "application/json")];
            if let Some(ref a) = auth {
                hdrs.push(("Authorization", a.as_str()));
            }
            let resp = http_request("POST", url, &hdrs, Some(&body)).await?;
            ensure!(
                (200..300).contains(&resp.status),
                "webhook DNS-01 present failed with HTTP {}",
                resp.status
            );
            Ok("webhook".to_owned())
        }
        other => bail!("unsupported DNS-01 provider {other:?}"),
    }
}

async fn dns01_cleanup(
    config: &AcmeConfig,
    domain: &str,
    txt_value: &str,
    record_id: &str,
) -> Result<()> {
    let provider = config
        .dns_provider
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let clean_domain = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    let fqdn = format!("_acme-challenge.{clean_domain}");
    let fallback_zone = root_domain(domain);

    match provider.as_str() {
        "cloudflare" => {
            if let Some((zone_id, rec_id)) = record_id.split_once(':') {
                let mut auth_headers: Vec<(&str, String)> = Vec::new();
                if let Some(token) = config.api_token.as_deref().filter(|s| !s.is_empty()) {
                    auth_headers.push(("Authorization", format!("Bearer {token}")));
                } else if let (Some(key), Some(email)) = (
                    config.api_key.as_deref().filter(|s| !s.is_empty()),
                    config.api_email.as_deref().filter(|s| !s.is_empty()),
                ) {
                    auth_headers.push(("X-Auth-Key", key.to_owned()));
                    auth_headers.push(("X-Auth-Email", email.to_owned()));
                }
                let hdr_refs: Vec<(&str, &str)> =
                    auth_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{rec_id}"
                );
                let _ = http_request("DELETE", &url, &hdr_refs, None).await;
            }
        }
        "digitalocean" => {
            if let Some(token) = config.api_token.as_deref().filter(|s| !s.is_empty()) {
                let auth = format!("Bearer {token}");
                let (zone_name, rec_id) = record_id
                    .split_once(':')
                    .unwrap_or((fallback_zone.as_str(), record_id));
                let url =
                    format!("https://api.digitalocean.com/v2/domains/{zone_name}/records/{rec_id}");
                let _ =
                    http_request("DELETE", &url, &[("Authorization", auth.as_str())], None).await;
            }
        }
        "porkbun" => {
            if let (Some(api_key), Some(secret)) = (
                config.api_key.as_deref().filter(|s| !s.is_empty()),
                config.api_token.as_deref().filter(|s| !s.is_empty()),
            ) {
                let (zone_name, rec_id) = record_id
                    .split_once(':')
                    .unwrap_or((fallback_zone.as_str(), record_id));
                let url =
                    format!("https://api.porkbun.com/api/json/v3/dns/delete/{zone_name}/{rec_id}");
                let body = serde_json::to_vec(&json!({
                    "apikey": api_key,
                    "secretapikey": secret,
                }))?;
                let _ = http_request(
                    "POST",
                    &url,
                    &[("Content-Type", "application/json")],
                    Some(&body),
                )
                .await;
            }
        }
        "hetzner" => {
            if let Some(token) = config.api_token.as_deref().filter(|s| !s.is_empty()) {
                let url = format!("https://dns.hetzner.com/api/v1/records/{record_id}");
                let _ = http_request("DELETE", &url, &[("Auth-API-Token", token)], None).await;
            }
        }
        "webhook" => {
            if let Some(url) = config.webhook_url.as_deref().filter(|s| !s.is_empty()) {
                let body = serde_json::to_vec(&json!({
                    "action": "cleanup",
                    "domain": domain,
                    "fqdn": fqdn,
                    "value": txt_value,
                }))?;
                let auth = config
                    .api_token
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|t| format!("Bearer {t}"));
                let mut hdrs = vec![("Content-Type", "application/json")];
                if let Some(ref a) = auth {
                    hdrs.push(("Authorization", a.as_str()));
                }
                let _ = http_request("POST", url, &hdrs, Some(&body)).await;
            }
        }
        _ => {}
    }
    Ok(())
}

// ============================================================================
// Minimal HTTP/1.1 + TLS Client & Atomic File Helpers
// ============================================================================

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

fn acme_tls_client_config() -> Result<Arc<ClientConfig>> {
    if let Some(cached) = ACME_TLS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    let roots = Arc::new(crate::dns::system_roots()?);
    let config = ClientConfig::builder(Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER))
        .with_root_certificates(roots)
        .with_no_client_auth()?;
    let arc = Arc::new(config);
    let _ = ACME_TLS_CACHE.set(Arc::clone(&arc));
    Ok(arc)
}

async fn acme_tls_client_config_async() -> Result<Arc<ClientConfig>> {
    if let Some(cached) = ACME_TLS_CACHE.get() {
        return Ok(Arc::clone(cached));
    }
    tokio::task::spawn_blocking(acme_tls_client_config)
        .await
        .context("ACME TLS client config task panicked")?
}

fn parse_url(raw: &str) -> Result<(bool, String, u16, String, String)> {
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("unsupported URL scheme in {raw:?}");
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open
            .find(']')
            .with_context(|| format!("unclosed IPv6 bracket in URL {raw:?}"))?;
        let ipv6_host = &after_open[..close_idx];
        ensure!(!ipv6_host.is_empty(), "empty IPv6 host in URL {raw:?}");
        let remainder = &after_open[close_idx + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .with_context(|| format!("invalid port in URL {raw:?}"))?
        } else {
            bail!("invalid IPv6 authority in URL {raw:?}");
        };
        (ipv6_host.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h.to_owned(), port)
        } else {
            (authority.to_owned(), default_port)
        }
    } else {
        (authority.to_owned(), default_port)
    };
    ensure!(!host.is_empty(), "empty host in URL {raw:?}");
    Ok((https, host, port, authority.to_owned(), path))
}

async fn http_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    tokio::time::timeout(HTTP_TIMEOUT, http_request_inner(method, url, headers, body))
        .await
        .with_context(|| format!("HTTP {method} {url} timed out"))?
}

async fn http_request_inner(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    let (https, host, port, host_header, path) = parse_url(url)?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: xrust-acme/1.0\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("connect to {host}:{port}"))?;

    if https {
        let tls_cfg = acme_tls_client_config_async().await?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("invalid TLS server name {host:?}"))?;
        let mut tls = TlsStream::connect(tcp, tls_cfg, server_name)
            .await
            .with_context(|| format!("TLS handshake with {host}:{port}"))?;
        tls.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tls.write_all(b).await?;
        }
        tls.flush().await?;
        read_http_response(tls, method == "HEAD").await
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tcp.write_all(b).await?;
        }
        tcp.flush().await?;
        read_http_response(tcp, method == "HEAD").await
    }
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                bail!("HTTP line exceeds {max_bytes}-byte limit");
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            bail!("HTTP line exceeds {max_bytes}-byte limit");
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .context("HTTP header line is not valid UTF-8")
        .map(Some)
}

async fn read_http_response<S: tokio::io::AsyncRead + Unpin>(
    stream: S,
    is_head: bool,
) -> Result<HttpResponse> {
    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_HTTP_HEADER_BYTES)
        .await?
        .context("unexpected EOF reading HTTP status line")?;
    let mut header_bytes = status_line.len();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .with_context(|| format!("invalid HTTP status line: {status_line:?}"))?;

    let mut headers = HashMap::new();
    loop {
        let remaining = MAX_HTTP_HEADER_BYTES
            .checked_sub(header_bytes)
            .filter(|&r| r > 0)
            .context("HTTP response headers exceed 64 KiB limit")?;
        let Some(line) = read_bounded_line(&mut reader, remaining).await? else {
            break;
        };
        header_bytes += line.len();
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    if is_head {
        return Ok(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        });
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        let mut out = Vec::new();
        let mut chunk_buf = [0u8; 8192];
        loop {
            let Some(size_line) = read_bounded_line(&mut reader, 1024).await? else {
                bail!("unexpected EOF reading HTTP chunk size");
            };
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            ensure!(!size_hex.is_empty(), "empty HTTP chunk size line");
            let size = usize::from_str_radix(size_hex, 16)
                .with_context(|| format!("invalid HTTP chunk size {size_hex:?}"))?;
            if size == 0 {
                let mut trailer_bytes = 0usize;
                loop {
                    let remaining = MAX_HTTP_HEADER_BYTES
                        .checked_sub(trailer_bytes)
                        .filter(|&r| r > 0)
                        .context("HTTP chunked trailers exceed 64 KiB limit")?;
                    let Some(trailer) = read_bounded_line(&mut reader, remaining).await? else {
                        break;
                    };
                    trailer_bytes += trailer.len();
                    if trailer == "\r\n" || trailer == "\n" {
                        break;
                    }
                }
                break;
            }
            let new_total = out
                .len()
                .checked_add(size)
                .context("HTTP chunked body size overflow")?;
            ensure!(
                new_total <= MAX_HTTP_BODY_BYTES,
                "HTTP chunked response body exceeds {MAX_HTTP_BODY_BYTES}-byte limit"
            );
            let mut remaining = size;
            while remaining > 0 {
                let to_read = remaining.min(chunk_buf.len());
                reader.read_exact(&mut chunk_buf[..to_read]).await?;
                out.extend_from_slice(&chunk_buf[..to_read]);
                remaining -= to_read;
            }
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .await
                .context("read HTTP chunk trailing CRLF")?;
            ensure!(crlf == *b"\r\n", "invalid HTTP chunk terminator");
        }
        out
    } else if let Some(cl_raw) = headers.get("content-length") {
        let content_len = cl_raw
            .trim()
            .parse::<usize>()
            .with_context(|| format!("invalid HTTP Content-Length {cl_raw:?}"))?;
        ensure!(
            content_len <= MAX_HTTP_BODY_BYTES,
            "HTTP Content-Length {content_len} exceeds {MAX_HTTP_BODY_BYTES}-byte limit"
        );
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        let mut remaining = content_len;
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let n = reader.read(&mut buf[..to_read]).await?;
            if n == 0 {
                bail!(
                    "unexpected EOF reading HTTP response body (expected {content_len} bytes, got {})",
                    out.len()
                );
            }
            out.extend_from_slice(&buf[..n]);
            remaining -= n;
        }
        out
    } else {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            ensure!(
                out.len() + n <= MAX_HTTP_BODY_BYTES,
                "HTTP response body exceeds {MAX_HTTP_BODY_BYTES}-byte limit"
            );
            out.extend_from_slice(&buf[..n]);
        }
        out
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn atomic_write_file(path: &Path, content: &[u8], is_private_key: bool) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("acme");
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if is_private_key { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = is_private_key;

    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("create temporary file {}", tmp_path.display()))?;
    let write_res = (|| -> Result<()> {
        use std::io::Write;
        file.write_all(content)
            .with_context(|| format!("write temporary file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("sync temporary file {}", tmp_path.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "atomically rename {} -> {}",
            tmp_path.display(),
            path.display()
        )
    }) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;

    #[test]
    fn acme_config_defaults() {
        let cfg: AcmeConfig = serde_json::from_value(json!({})).unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.provider, "certbot");
        assert_eq!(cfg.renew_before_days, 7);
        assert_eq!(cfg.challenge, "http-01");
        assert!(cfg.email.is_none());
        assert!(cfg.domains.is_empty());
        assert!(cfg.certbot_extra_args.is_empty());
    }

    #[test]
    fn empty_and_whitespace_email_skipped() {
        for email in [None, Some(""), Some("   "), Some("\t\n")] {
            let cfg = AcmeConfig {
                enabled: true,
                email: email.map(str::to_owned),
                domains: vec!["example.com".to_owned()],
                ..AcmeConfig::default()
            };
            assert!(cfg.normalized_email().is_none());
            let args = build_certbot_args(
                &cfg,
                Path::new("/tmp/fullchain.pem"),
                Path::new("/tmp/privkey.pem"),
            );
            assert!(
                args.iter()
                    .any(|a| a == "--register-unsafely-without-email")
            );
            assert!(!args.iter().any(|a| a == "--email" || a == "-m"));
        }

        let cfg_with_email = AcmeConfig {
            enabled: true,
            email: Some("  admin@example.com ".to_owned()),
            domains: vec!["example.com".to_owned()],
            ..AcmeConfig::default()
        };
        assert_eq!(cfg_with_email.normalized_email(), Some("admin@example.com"));
        let args = build_certbot_args(
            &cfg_with_email,
            Path::new("/tmp/fullchain.pem"),
            Path::new("/tmp/privkey.pem"),
        );
        assert!(args.iter().any(|a| a == "--email"));
        assert!(args.iter().any(|a| a == "admin@example.com"));
        assert!(
            !args
                .iter()
                .any(|a| a == "--register-unsafely-without-email")
        );
    }

    #[test]
    fn directory_url_resolution() {
        let mut cfg = AcmeConfig::default();
        assert_eq!(cfg.resolve_directory_url().unwrap(), None);

        cfg.provider = "letsencrypt".to_owned();
        assert_eq!(
            cfg.resolve_directory_url().unwrap().as_deref(),
            Some("https://acme-v02.api.letsencrypt.org/directory")
        );

        cfg.provider = "letsencrypt-staging".to_owned();
        assert_eq!(
            cfg.resolve_directory_url().unwrap().as_deref(),
            Some("https://acme-staging-v02.api.letsencrypt.org/directory")
        );

        cfg.provider = "zerossl".to_owned();
        assert_eq!(
            cfg.resolve_directory_url().unwrap().as_deref(),
            Some("https://acme.zerossl.com/v2/DV90")
        );

        cfg.provider = "google".to_owned();
        assert_eq!(
            cfg.resolve_directory_url().unwrap().as_deref(),
            Some("https://dv.acme-v02.api.pki.goog/directory")
        );

        cfg.provider = "buypass".to_owned();
        assert_eq!(
            cfg.resolve_directory_url().unwrap().as_deref(),
            Some("https://api.buypass.com/acme/directory")
        );

        cfg.provider = "custom".to_owned();
        assert!(cfg.resolve_directory_url().is_err());
        cfg.directory_url = Some("https://acme.internal/dir".to_owned());
        assert_eq!(
            cfg.resolve_directory_url().unwrap().as_deref(),
            Some("https://acme.internal/dir")
        );
    }

    #[test]
    fn cert_expiry_calculation() {
        let now = SystemTime::now();
        let now_dt = OffsetDateTime::from(now);
        let mut params = rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        params.not_before = now_dt - time::Duration::days(1);
        params.not_after = now_dt + time::Duration::days(10);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();

        let remaining = cert_remaining_days_from_pem(pem.as_bytes(), now).unwrap();
        assert!(
            (9..=10).contains(&remaining),
            "expected ~10 days, got {remaining}"
        );

        // Expired certificate
        let mut expired_params =
            rcgen::CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        expired_params.not_before = now_dt - time::Duration::days(30);
        expired_params.not_after = now_dt - time::Duration::days(2);
        let expired_cert = expired_params.self_signed(&key).unwrap();
        let expired_remaining =
            cert_remaining_days_from_pem(expired_cert.pem().as_bytes(), now).unwrap();
        assert!(
            expired_remaining < 0,
            "expected negative remaining days, got {expired_remaining}"
        );
    }

    #[tokio::test]
    async fn graceful_failure_on_unreachable_provider() {
        let tmp_dir = std::env::temp_dir().join(format!("xrust-acme-test-{}", std::process::id()));
        let cert_path = tmp_dir.join("fullchain.pem");
        let key_path = tmp_dir.join("privkey.pem");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        let cfg = AcmeConfig {
            enabled: true,
            provider: "custom".to_owned(),
            directory_url: Some("http://127.0.0.1:1/unreachable-acme".to_owned()),
            domains: vec!["example.com".to_owned()],
            ..AcmeConfig::default()
        };

        // Must NOT panic or abort — returns false and logs [Error].
        let renewed = ensure_certificate_graceful(&cfg, &cert_path, &key_path).await;
        assert!(!renewed);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn parse_url_ipv6_and_ipv4() {
        let (https, host, port, authority, path) = parse_url("https://[::1]:8443/dir").unwrap();
        assert!(https);
        assert_eq!(host, "::1");
        assert_eq!(port, 8443);
        assert_eq!(authority, "[::1]:8443");
        assert_eq!(path, "/dir");

        let (https, host, port, authority, path) = parse_url("http://[::1]/dir").unwrap();
        assert!(!https);
        assert_eq!(host, "::1");
        assert_eq!(port, 80);
        assert_eq!(authority, "[::1]");
        assert_eq!(path, "/dir");

        let (https, host, port, authority, path) = parse_url("https://[2001:db8::1]").unwrap();
        assert!(https);
        assert_eq!(host, "2001:db8::1");
        assert_eq!(port, 443);
        assert_eq!(authority, "[2001:db8::1]");
        assert_eq!(path, "/");

        let (https, host, port, authority, path) =
            parse_url("http://127.0.0.1:8080/acme/dir").unwrap();
        assert!(!https);
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 8080);
        assert_eq!(authority, "127.0.0.1:8080");
        assert_eq!(path, "/acme/dir");

        let (https, host, port, authority, path) =
            parse_url("https://acme-v02.api.letsencrypt.org/directory").unwrap();
        assert!(https);
        assert_eq!(host, "acme-v02.api.letsencrypt.org");
        assert_eq!(port, 443);
        assert_eq!(authority, "acme-v02.api.letsencrypt.org");
        assert_eq!(path, "/directory");

        assert!(parse_url("https://[::1/dir").is_err());
        assert!(parse_url("https://[]/dir").is_err());
        assert!(parse_url("https://[::1]:notaport/dir").is_err());
        assert!(parse_url("https://[::1]extra/dir").is_err());
        assert!(parse_url("ftp://example.com/dir").is_err());
    }

    #[tokio::test]
    async fn read_http_response_header_and_body_caps() {
        // Valid chunked response
        let valid_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = read_http_response(&valid_chunked[..], false).await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");

        // Invalid chunk size hex must return Err (not silently truncate)
        let bad_hex =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzzzz\r\nabcd\r\n0\r\n\r\n";
        assert!(read_http_response(&bad_hex[..], false).await.is_err());

        // Oversized chunk declaration rejected before reading/allocating
        let huge_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400001\r\n";
        assert!(read_http_response(&huge_chunk[..], false).await.is_err());

        // Oversized Content-Length rejected immediately
        let huge_cl = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_HTTP_BODY_BYTES + 1
        );
        assert!(read_http_response(huge_cl.as_bytes(), false).await.is_err());

        // Read-to-EOF body exceeding MAX_HTTP_BODY_BYTES rejected
        let mut huge_eof = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        huge_eof.resize(huge_eof.len() + MAX_HTTP_BODY_BYTES + 1, b'x');
        assert!(read_http_response(&huge_eof[..], false).await.is_err());

        // Oversized headers exceeding MAX_HTTP_HEADER_BYTES before \r\n\r\n rejected
        let mut huge_hdr = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        huge_hdr.resize(MAX_HTTP_HEADER_BYTES + 128, b'a');
        huge_hdr.extend_from_slice(b"\r\n\r\n");
        assert!(read_http_response(&huge_hdr[..], false).await.is_err());
    }

    #[test]
    fn zone_candidates_multi_label_tlds() {
        assert_eq!(
            zone_candidates("a.b.example.co.uk"),
            vec![
                "a.b.example.co.uk",
                "b.example.co.uk",
                "example.co.uk",
                "co.uk",
            ]
        );
        assert_eq!(
            zone_candidates("*.sub.example.com.au."),
            vec!["sub.example.com.au", "example.com.au", "com.au"]
        );
        assert_eq!(
            zone_candidates("sub.example.com"),
            vec!["sub.example.com", "example.com"]
        );
        assert_eq!(zone_candidates("example.com"), vec!["example.com"]);
        assert!(zone_candidates("").is_empty());
        assert_eq!(root_domain("sub.example.com"), "example.com");
        assert_eq!(root_domain("*.example.com."), "example.com");
    }

    #[test]
    fn atomic_write_file_permissions_and_uniqueness() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "xrust-acme-atomic-test-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let key_path = tmp_dir.join("privkey.pem");
        let cert_path = tmp_dir.join("fullchain.pem");

        atomic_write_file(&key_path, b"PRIVATE-KEY-DATA", true).unwrap();
        atomic_write_file(&cert_path, b"PUBLIC-CERT-DATA", false).unwrap();

        assert_eq!(std::fs::read(&key_path).unwrap(), b"PRIVATE-KEY-DATA");
        assert_eq!(std::fs::read(&cert_path).unwrap(), b"PUBLIC-CERT-DATA");

        // No leftover temporary files remain
        let mut entries: Vec<String> = std::fs::read_dir(&tmp_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        assert_eq!(entries, vec!["fullchain.pem", "privkey.pem"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode, 0o600, "private key must have 0600 permissions");
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn http01_exact_request_line_matching() {
        let path = "/.well-known/acme-challenge/tok-123_ABC";
        assert!(http01_request_matches(
            format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes(),
            path
        ));
        assert!(http01_request_matches(
            format!("GET {path} HTTP/1.0\r\n\r\n").as_bytes(),
            path
        ));
        // Reject substring / prefix / query / header tricks and non-GET methods
        assert!(!http01_request_matches(
            format!("GET {path}extra HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes(),
            path
        ));
        assert!(!http01_request_matches(
            format!("GET /evil?next={path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes(),
            path
        ));
        assert!(!http01_request_matches(
            format!("GET / HTTP/1.1\r\nX-Inject: {path}\r\n\r\n").as_bytes(),
            path
        ));
        assert!(!http01_request_matches(
            format!("POST {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes(),
            path
        ));
        assert!(!http01_request_matches(
            format!("GET {path} HTTP/1.1 trailing\r\n\r\n").as_bytes(),
            path
        ));
        assert!(!http01_request_matches(
            format!("GET {path} HTTP/\r\n\r\n").as_bytes(),
            path
        ));
        assert!(!http01_request_matches(
            format!("GET {path} HTTP/1.1").as_bytes(),
            path
        ));
    }

    #[tokio::test]
    async fn http01_segmented_request_and_substring_rejection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let token = "segmented-token-42".to_owned();
        let key_auth = "segmented-token-42.thumbprint99".to_owned();
        let server = tokio::spawn(serve_http01_challenge(
            listener,
            token.clone(),
            key_auth.clone(),
            stop_rx,
        ));

        // 1. Valid request fragmented across small TCP writes
        {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
            );
            for chunk in req.as_bytes().chunks(3) {
                client.write_all(chunk).await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8(resp).unwrap();
            assert!(
                resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
                "unexpected response: {resp_str:?}"
            );
            assert!(resp_str.ends_with(&format!("\r\n\r\n{key_auth}")));
        }

        // 2. Substring trick in query string must return 404
        {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /other?x=/.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: example.com\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8(resp).unwrap();
            assert!(
                resp_str.starts_with("HTTP/1.1 404 Not Found\r\n"),
                "expected 404 for query trick, got {resp_str:?}"
            );
        }

        // 3. Header injection trick must return 404
        {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let req =
                format!("GET / HTTP/1.1\r\nX-Path: /.well-known/acme-challenge/{token}\r\n\r\n");
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let resp_str = String::from_utf8(resp).unwrap();
            assert!(
                resp_str.starts_with("HTTP/1.1 404 Not Found\r\n"),
                "expected 404 for header trick, got {resp_str:?}"
            );
        }

        let _ = stop_tx.send(());
        let _ = server.await;
    }

    #[test]
    fn bad_nonce_detection_and_retry_after_parsing() {
        let bad_nonce_body =
            br#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"JWS has an invalid anti-replay nonce"}"#;
        assert!(is_acme_bad_nonce(400, bad_nonce_body));
        assert!(!is_acme_bad_nonce(200, bad_nonce_body));
        assert!(!is_acme_bad_nonce(500, bad_nonce_body));
        assert!(!is_acme_bad_nonce(
            400,
            br#"{"type":"urn:ietf:params:acme:error:orderNotReady"}"#
        ));
        assert!(!is_acme_bad_nonce(400, b"not json"));

        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(parse_retry_after(None, now), DEFAULT_POLL_INTERVAL);
        assert_eq!(parse_retry_after(Some("  "), now), DEFAULT_POLL_INTERVAL);
        assert_eq!(parse_retry_after(Some("5"), now), Duration::from_secs(5));
        assert_eq!(parse_retry_after(Some("0"), now), MIN_POLL_INTERVAL);
        assert_eq!(parse_retry_after(Some("999"), now), MAX_POLL_INTERVAL);
        assert_eq!(
            parse_retry_after(Some("invalid"), now),
            DEFAULT_POLL_INTERVAL
        );

        let future_date = httpdate::fmt_http_date(now + Duration::from_secs(12));
        assert_eq!(
            parse_retry_after(Some(&future_date), now),
            Duration::from_secs(12)
        );
        let past_date = httpdate::fmt_http_date(now - Duration::from_secs(10));
        assert_eq!(parse_retry_after(Some(&past_date), now), MIN_POLL_INTERVAL);
        let far_future_date = httpdate::fmt_http_date(now + Duration::from_secs(3600));
        assert_eq!(
            parse_retry_after(Some(&far_future_date), now),
            MAX_POLL_INTERVAL
        );
    }

    #[tokio::test]
    async fn post_jws_retries_on_bad_nonce_and_uses_returned_nonce() {
        use std::sync::Mutex;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let seen_nonces = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_nonces);

        let server = tokio::spawn(async move {
            let mut post_count = 0usize;
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut reader = BufReader::new(&mut stream);
                let Some(req_line) = read_bounded_line(&mut reader, 4096).await.unwrap() else {
                    continue;
                };
                let mut content_len = 0usize;
                loop {
                    let Some(line) = read_bounded_line(&mut reader, 4096).await.unwrap() else {
                        break;
                    };
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body).await.unwrap();
                }

                if req_line.starts_with("GET /directory ") {
                    let dir = json!({
                        "newNonce": format!("http://{addr}/new-nonce"),
                        "newAccount": format!("http://{addr}/new-account"),
                        "newOrder": format!("http://{addr}/new-order"),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        dir.len(),
                        dir
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                } else if req_line.starts_with("HEAD /new-nonce ") {
                    let resp = "HTTP/1.1 200 OK\r\nReplay-Nonce: nonce-initial\r\nConnection: close\r\n\r\n";
                    stream.write_all(resp.as_bytes()).await.unwrap();
                } else if req_line.starts_with("POST /new-account ") {
                    let jws: Value = serde_json::from_slice(&body).unwrap();
                    let prot_raw = URL_SAFE_NO_PAD
                        .decode(jws["protected"].as_str().unwrap())
                        .unwrap();
                    let prot: Value = serde_json::from_slice(&prot_raw).unwrap();
                    seen_clone
                        .lock()
                        .unwrap()
                        .push(prot["nonce"].as_str().unwrap().to_owned());

                    post_count += 1;
                    if post_count <= 2 {
                        let err_body =
                            r#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale"}"#;
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/problem+json\r\nReplay-Nonce: nonce-retry-{post_count}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            err_body.len(),
                            err_body
                        );
                        stream.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        let ok_body = r#"{"status":"valid"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nLocation: http://{addr}/acct/1\r\nReplay-Nonce: nonce-final\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            ok_body.len(),
                            ok_body
                        );
                        stream.write_all(resp.as_bytes()).await.unwrap();
                        break;
                    }
                }
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "xrust-acme-badnonce-test-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let key_path = tmp_dir.join("acme_account.key");
        let mut client = AcmeClient::new(&format!("{base}/directory"), &key_path)
            .await
            .unwrap();
        let cfg = AcmeConfig {
            enabled: true,
            provider: "custom".to_owned(),
            directory_url: Some(format!("{base}/directory")),
            domains: vec!["example.com".to_owned()],
            ..AcmeConfig::default()
        };
        client.register_account(&cfg).await.unwrap();
        assert_eq!(
            client.kid.as_deref(),
            Some(format!("{base}/acct/1").as_str())
        );
        assert_eq!(
            *seen_nonces.lock().unwrap(),
            vec!["nonce-initial", "nonce-retry-1", "nonce-retry-2"]
        );

        let _ = server.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn eab_probes_only_return_existing_and_valid_order_skips_finalize() {
        use std::sync::atomic::AtomicBool;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let saw_only_return_existing = Arc::new(AtomicBool::new(false));
        let saw_eab = Arc::new(AtomicBool::new(false));
        let saw_finalize = Arc::new(AtomicBool::new(false));

        let ore_flag = Arc::clone(&saw_only_return_existing);
        let eab_flag = Arc::clone(&saw_eab);
        let fin_flag = Arc::clone(&saw_finalize);

        let server = tokio::spawn(async move {
            for _ in 0..10 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut reader = BufReader::new(&mut stream);
                let Some(req_line) = read_bounded_line(&mut reader, 4096).await.unwrap() else {
                    continue;
                };
                let mut content_len = 0usize;
                loop {
                    let Some(line) = read_bounded_line(&mut reader, 4096).await.unwrap() else {
                        break;
                    };
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    reader.read_exact(&mut body).await.unwrap();
                }

                if req_line.starts_with("GET /directory ") {
                    let dir = json!({
                        "newNonce": format!("http://{addr}/new-nonce"),
                        "newAccount": format!("http://{addr}/new-account"),
                        "newOrder": format!("http://{addr}/new-order"),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        dir.len(),
                        dir
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                } else if req_line.starts_with("HEAD /new-nonce ") {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nReplay-Nonce: n1\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                } else if req_line.starts_with("POST /new-account ") {
                    let jws: Value = serde_json::from_slice(&body).unwrap();
                    let payload_raw = URL_SAFE_NO_PAD
                        .decode(jws["payload"].as_str().unwrap())
                        .unwrap();
                    let payload: Value = serde_json::from_slice(&payload_raw).unwrap();
                    if payload.get("onlyReturnExisting") == Some(&Value::Bool(true)) {
                        ore_flag.store(true, Ordering::SeqCst);
                    }
                    if payload.get("externalAccountBinding").is_some() {
                        eab_flag.store(true, Ordering::SeqCst);
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nLocation: http://{addr}/acct/existing\r\nReplay-Nonce: n2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                } else if req_line.starts_with("POST /new-order ") {
                    let order_json = json!({
                        "status": "valid",
                        "authorizations": [],
                        "finalize": format!("http://{addr}/finalize"),
                        "certificate": format!("http://{addr}/cert/1"),
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nLocation: http://{addr}/order/1\r\nReplay-Nonce: n3\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        order_json.len(),
                        order_json
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                } else if req_line.starts_with("POST /finalize ") {
                    fin_flag.store(true, Ordering::SeqCst);
                    stream
                        .write_all(
                            b"HTTP/1.1 403 Forbidden\r\nReplay-Nonce: n4\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                } else if req_line.starts_with("POST /cert/1 ") {
                    let pem = "-----BEGIN CERTIFICATE-----\nTESTCERT\n-----END CERTIFICATE-----\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nReplay-Nonce: n5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        pem.len(),
                        pem
                    );
                    stream.write_all(resp.as_bytes()).await.unwrap();
                    break;
                }
            }
        });

        let tmp_dir = std::env::temp_dir().join(format!(
            "xrust-acme-valid-order-test-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let cert_path = tmp_dir.join("fullchain.pem");
        let key_path = tmp_dir.join("privkey.pem");
        atomic_write_file(&key_path, b"EXISTING-PRIVATE-KEY", true).unwrap();

        let cfg = AcmeConfig {
            enabled: true,
            provider: "custom".to_owned(),
            directory_url: Some(format!("{base}/directory")),
            eab_kid: Some("kid-1".to_owned()),
            eab_hmac_key: Some(URL_SAFE_NO_PAD.encode(b"secret-hmac-key-bytes")),
            domains: vec!["  example.com ".to_owned(), " ".to_owned()],
            ..AcmeConfig::default()
        };

        run_acme_v2_issuance(&cfg, &format!("{base}/directory"), &cert_path, &key_path)
            .await
            .unwrap();

        assert!(saw_only_return_existing.load(Ordering::SeqCst));
        assert!(
            !saw_eab.load(Ordering::SeqCst),
            "should not re-send single-use EAB when onlyReturnExisting succeeds"
        );
        assert!(
            !saw_finalize.load(Ordering::SeqCst),
            "must skip POST finalize when order.status == valid"
        );
        assert_eq!(
            std::fs::read_to_string(&cert_path).unwrap(),
            "-----BEGIN CERTIFICATE-----\nTESTCERT\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(
            std::fs::read_to_string(&key_path).unwrap(),
            "EXISTING-PRIVATE-KEY",
            "must preserve existing private key when skipping finalize on valid order"
        );

        let _ = server.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn tls_alpn01_cert_generation_and_responder_handshake() {
        use std::hash::Hasher;
        use std::sync::Mutex;

        use rustls::client::danger::{
            HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
            VerifiedIdentity,
        };
        use rustls::crypto::{SignatureScheme, WebPkiSupportedAlgorithms};
        use x509_parser::extensions::{GeneralName, ParsedExtension};

        let domain = "alpn.example.com";
        let key_auth = "alpn-token.account-thumbprint";
        let (cert_der, server_cfg) = build_tls_alpn01_identity(domain, key_auth).unwrap();

        // Verify X.509 SAN and RFC 8737 critical acmeIdentifier extension (1.3.6.1.5.5.7.1.31)
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert_der).unwrap();
        let mut saw_san = false;
        let mut saw_acme_ext = false;
        let expected_digest = digest::digest(&SHA256, key_auth.as_bytes());
        let mut expected_der_value = Vec::with_capacity(34);
        expected_der_value.push(0x04); // OCTET STRING tag
        expected_der_value.push(0x20); // length 32
        expected_der_value.extend_from_slice(expected_digest.as_ref());

        for ext in parsed.extensions() {
            if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
                assert_eq!(san.general_names.len(), 1);
                assert!(matches!(
                    san.general_names[0],
                    GeneralName::DNSName(name) if name == domain
                ));
                saw_san = true;
            }
            if ext.oid.to_id_string() == "1.3.6.1.5.5.7.1.31" {
                assert!(
                    ext.critical,
                    "id-pe-acmeIdentifier extension must be critical"
                );
                assert_eq!(ext.value, expected_der_value.as_slice());
                saw_acme_ext = true;
            }
        }
        assert!(saw_san, "TLS-ALPN-01 cert missing exact SAN");
        assert!(
            saw_acme_ext,
            "TLS-ALPN-01 cert missing 1.3.6.1.5.5.7.1.31 acmeIdentifier extension"
        );
        assert_eq!(server_cfg.alpn_protocols.len(), 1);
        assert_eq!(server_cfg.alpn_protocols[0].as_ref(), b"acme-tls/1");

        // Verify real loopback TLS handshake negotiating acme-tls/1 and presenting the cert
        #[derive(Debug)]
        struct CaptureVerifier {
            algorithms: WebPkiSupportedAlgorithms,
            captured_cert: Arc<Mutex<Option<Vec<u8>>>>,
        }
        impl ServerVerifier for CaptureVerifier {
            fn verify_identity<'a>(
                &self,
                server: &ServerIdentity<'a, '_>,
            ) -> std::result::Result<VerifiedIdentity<'a>, rustls::Error> {
                if let rustls::crypto::Identity::X509(cert) = server.identity {
                    *self.captured_cert.lock().unwrap() = Some(cert.end_entity.as_ref().to_vec());
                }
                Ok(VerifiedIdentity::assertion(server.identity.clone()))
            }
            fn verify_tls12_signature(
                &self,
                _input: &SignatureVerificationInput<'_>,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                // webpki's verify_tls12_signature parses the cert and rejects the
                // RFC 8737 critical `id-pe-acmeIdentifier` extension; the test
                // validates the exact DER certificate and extension below.
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _input: &SignatureVerificationInput<'_>,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.algorithms.supported_schemes()
            }
            fn request_ocsp_response(&self) -> bool {
                false
            }
            fn hash_config(&self, hasher: &mut dyn Hasher) {
                hasher.write(b"acme-tls-alpn01-test");
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(serve_tls_alpn01_challenge(listener, server_cfg, stop_rx));

        let captured = Arc::new(Mutex::new(None));
        let provider = Arc::new(rustls_aws_lc_rs::DEFAULT_PROVIDER);
        let verifier = Arc::new(CaptureVerifier {
            algorithms: provider.signature_verification_algorithms,
            captured_cert: Arc::clone(&captured),
        });
        let mut client_cfg = ClientConfig::builder(provider)
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
            .unwrap();
        client_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec().into()];

        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from(domain.to_owned()).unwrap();
        let tls = TlsStream::connect(tcp, Arc::new(client_cfg), server_name)
            .await
            .unwrap();
        assert_eq!(tls.alpn_protocol(), Some("acme-tls/1"));
        assert_eq!(
            captured.lock().unwrap().as_deref(),
            Some(cert_der.as_slice())
        );

        let _ = stop_tx.send(());
        let _ = server_task.await;

        // Certbot provider must explicitly reject tls-alpn-01
        let certbot_alpn = AcmeConfig {
            enabled: true,
            provider: "certbot".to_owned(),
            challenge: "tls-alpn-01".to_owned(),
            domains: vec![domain.to_owned()],
            ..AcmeConfig::default()
        };
        let err = issue_certificate(
            &certbot_alpn,
            Path::new("/tmp/unused-cert.pem"),
            Path::new("/tmp/unused-key.pem"),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("certbot does not support"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn csr_domain_trimming_and_empty_rejection() {
        use x509_parser::certification_request::X509CertificationRequest;
        use x509_parser::extensions::{GeneralName, ParsedExtension};
        use x509_parser::prelude::FromDer;

        let (_, csr_b64) = generate_domain_key_and_csr(&[
            "  example.com \t".to_owned(),
            "".to_owned(),
            "   ".to_owned(),
            "\nwww.example.com  ".to_owned(),
        ])
        .unwrap();
        let csr_der = URL_SAFE_NO_PAD.decode(&csr_b64).unwrap();
        let (_, csr) = X509CertificationRequest::from_der(&csr_der).unwrap();
        let mut dns_names = Vec::new();
        if let Some(exts) = csr.requested_extensions() {
            for ext in exts {
                if let ParsedExtension::SubjectAlternativeName(san) = ext {
                    for gn in &san.general_names {
                        if let GeneralName::DNSName(name) = gn {
                            dns_names.push((*name).to_owned());
                        }
                    }
                }
            }
        }
        assert_eq!(dns_names, vec!["example.com", "www.example.com"]);

        assert!(generate_domain_key_and_csr(&["  ".to_owned(), "\t".to_owned()]).is_err());
        assert!(generate_domain_key_and_csr(&[]).is_err());
    }

    #[test]
    fn certbot_args_cert_name_and_install_output() {
        let cfg = AcmeConfig {
            enabled: true,
            provider: "certbot".to_owned(),
            domains: vec![" *.example.com ".to_owned(), "example.com".to_owned()],
            ..AcmeConfig::default()
        };
        let args = build_certbot_args(
            &cfg,
            Path::new("/etc/xrust/acme/example/fullchain.pem"),
            Path::new("/etc/xrust/acme/example/privkey.pem"),
        );
        assert!(
            args.windows(2)
                .any(|w| w == ["--cert-name", "_wildcard.example.com"])
        );
        assert!(
            !args
                .iter()
                .any(|a| a == "--fullchain-path" || a == "--key-path")
        );

        // Explicit --cert-name and --config-dir in certbotExtraArgs are respected
        let custom_cfg = AcmeConfig {
            enabled: true,
            provider: "certbot".to_owned(),
            domains: vec!["example.com".to_owned()],
            certbot_extra_args: vec![
                "--cert-name".to_owned(),
                "my-lineage".to_owned(),
                "--config-dir=/var/lib/custom-le".to_owned(),
            ],
            ..AcmeConfig::default()
        };
        assert_eq!(certbot_cert_name(&custom_cfg), "my-lineage");
        assert_eq!(
            certbot_config_dir(&custom_cfg),
            PathBuf::from("/var/lib/custom-le")
        );
        let custom_args = build_certbot_args(
            &custom_cfg,
            Path::new("/tmp/c.pem"),
            Path::new("/tmp/k.pem"),
        );
        assert_eq!(
            custom_args.iter().filter(|a| *a == "--cert-name").count(),
            1,
            "should not duplicate --cert-name when user provides it"
        );

        // install_certbot_output atomically copies live/{fullchain,privkey}.pem with 0600 key perms
        let tmp_dir = std::env::temp_dir().join(format!(
            "xrust-acme-certbot-install-{}-{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let live_dir = tmp_dir.join("live/example.com");
        let dst_cert = tmp_dir.join("out/fullchain.pem");
        let dst_key = tmp_dir.join("out/privkey.pem");

        // Missing files must fail clearly
        assert!(install_certbot_output(&live_dir, &dst_cert, &dst_key, false).is_err());

        std::fs::create_dir_all(&live_dir).unwrap();
        std::fs::write(live_dir.join("fullchain.pem"), b"CERT-CHAIN-PEM").unwrap();
        std::fs::write(live_dir.join("privkey.pem"), b"PRIV-KEY-PEM").unwrap();

        install_certbot_output(&live_dir, &dst_cert, &dst_key, false).unwrap();
        assert_eq!(std::fs::read(&dst_cert).unwrap(), b"CERT-CHAIN-PEM");
        assert_eq!(std::fs::read(&dst_key).unwrap(), b"PRIV-KEY-PEM");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = std::fs::metadata(&dst_key).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
