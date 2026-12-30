//! TLS / mTLS termination, client certificate verification (RFC 8705),
//! and RFC 9440 `Client-Cert` formatting for Pingora edge listeners.

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use common::config::ClientAuthMode;
use http::HeaderName;
use pingora::listeners::tls::TlsSettings;
use pingora::listeners::TlsAccept;
use pingora_core::protocols::tls::TlsRef;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore};
use sha2::{Digest, Sha256};
use std::any::Any;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// Maximum accepted leaf client certificate DER size (16 KiB) for RFC 9440 forwarding.
pub const MAX_CLIENT_CERT_DER_BYTES: usize = 16 * 1024;

/// Default RFC 9440 client certificate header name.
pub const DEFAULT_CLIENT_CERT_HEADER: &str = "client-cert";

/// Default client certificate verification status header name.
pub const DEFAULT_CLIENT_VERIFY_HEADER: &str = "x-ssl-client-verify";

/// Load TLS cert and key from PEM files.
/// In production, use certbot + ACME or mount from secrets.
pub fn tls_settings(cert_pem: &Path, key_pem: &Path) -> (String, String) {
    (
        cert_pem.to_str().unwrap().to_string(),
        key_pem.to_str().unwrap().to_string(),
    )
}

/// Format raw DER bytes as an RFC 9440 Structured Fields Byte Sequence (`:<base64>:`).
pub fn format_rfc9440_client_cert(der: &[u8]) -> Option<String> {
    if der.is_empty() || der.len() > MAX_CLIENT_CERT_DER_BYTES {
        return None;
    }
    Some(format!(":{}:", STANDARD.encode(der)))
}

/// Parse an RFC 9440 Structured Fields Byte Sequence (`:<base64>:` with
/// optional SF parameters `;key=val`) into raw DER bytes.
pub fn parse_rfc9440_client_cert(header_value: &str) -> Result<Vec<u8>, String> {
    let trimmed = header_value.trim();
    let rest = trimmed.strip_prefix(':').ok_or_else(|| {
        "Client-Cert header must be an RFC 9440 byte sequence (:<base64>:)".to_string()
    })?;
    let (inner, trailing) = rest.split_once(':').ok_or_else(|| {
        "Client-Cert header must be an RFC 9440 byte sequence (:<base64>:)".to_string()
    })?;
    let trailing = trailing.trim();
    if !trailing.is_empty() && !trailing.starts_with(';') {
        return Err(
            "Client-Cert header has invalid trailing data after RFC 9440 byte sequence".to_string(),
        );
    }
    let der = STANDARD
        .decode(inner)
        .map_err(|e| format!("invalid base64 in Client-Cert header: {e}"))?;
    if der.is_empty() || der.len() > MAX_CLIENT_CERT_DER_BYTES {
        return Err(format!(
            "Client-Cert DER length {} out of bounds (1..={})",
            der.len(),
            MAX_CLIENT_CERT_DER_BYTES
        ));
    }
    Ok(der)
}

/// Compute the RFC 8705 §3 certificate thumbprint (`x5t#S256` = base64url_nopad(SHA-256(DER))).
pub fn compute_x5t_s256(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

/// Verified TLS peer certificate captured at handshake completion and attached
/// to Pingora's `SslDigest` extension.
///
/// Both the RFC 9440 `Client-Cert` header value and RFC 8705 §3 `x5t#S256`
/// thumbprint are precomputed once at TLS handshake so multiplexed HTTP/2
/// requests incur zero per-request base64 encoding or SHA-256 hashing.
#[derive(Clone)]
pub struct PeerClientCert {
    /// Leaf X.509 certificate in DER encoding.
    pub leaf_der: Vec<u8>,
    /// `true` if the certificate chain was verified against the configured CA roots;
    /// `false` if accepted unverified (e.g., `self_signed_tls_client_auth`).
    pub verified: bool,
    rfc9440_header: Option<String>,
    x5t_s256: String,
    /// Parsed X.509 `notAfter` Unix timestamp (seconds) so long-lived HTTP/2
    /// connections can reject requests after the peer certificate expires.
    not_after_unix_secs: Option<i64>,
}

impl std::fmt::Debug for PeerClientCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never log raw certificate bytes or header values.
        f.debug_struct("PeerClientCert")
            .field("der_len", &self.leaf_der.len())
            .field("verified", &self.verified)
            .field("x5t_s256", &self.x5t_s256)
            .finish()
    }
}

impl PeerClientCert {
    pub fn new(leaf_der: Vec<u8>, verified: bool) -> Self {
        let rfc9440_header = format_rfc9440_client_cert(&leaf_der);
        let x5t_s256 = compute_x5t_s256(&leaf_der);
        let not_after_unix_secs = x509_parser::parse_x509_certificate(&leaf_der)
            .ok()
            .map(|(_, cert)| cert.validity().not_after.timestamp());
        Self {
            leaf_der,
            verified,
            rfc9440_header,
            x5t_s256,
            not_after_unix_secs,
        }
    }

    /// Returns `true` if the peer certificate has a parsed X.509 `notAfter`
    /// timestamp that is now in the past (protects long-lived H2 connections).
    pub fn is_expired(&self) -> bool {
        let Some(not_after) = self.not_after_unix_secs else {
            return false;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        now > not_after
    }

    pub fn rfc9440_header_value(&self) -> Option<&str> {
        self.rfc9440_header.as_deref()
    }

    pub fn verify_header_value(&self) -> &'static str {
        if self.verified {
            "SUCCESS"
        } else {
            "NONE"
        }
    }

    pub fn x5t_s256(&self) -> &str {
        &self.x5t_s256
    }
}

/// Per-listener header sanitization & RFC 9440 forwarding policy.
#[derive(Debug, Clone)]
pub struct MtlsForwardingPolicy {
    pub forward_client_cert_header: bool,
    pub cert_header_name: HeaderName,
    pub verify_header_name: HeaderName,
}

impl Default for MtlsForwardingPolicy {
    fn default() -> Self {
        Self {
            forward_client_cert_header: false,
            cert_header_name: HeaderName::from_static(DEFAULT_CLIENT_CERT_HEADER),
            verify_header_name: HeaderName::from_static(DEFAULT_CLIENT_VERIFY_HEADER),
        }
    }
}

impl MtlsForwardingPolicy {
    pub fn new(
        forward_client_cert_header: bool,
        cert_header_name: &str,
        verify_header_name: &str,
    ) -> Result<Self, String> {
        let cert_header_name = HeaderName::from_bytes(cert_header_name.trim().as_bytes())
            .map_err(|e| format!("invalid cert_header_name '{cert_header_name}': {e}"))?;
        let verify_header_name = HeaderName::from_bytes(verify_header_name.trim().as_bytes())
            .map_err(|e| format!("invalid verify_header_name '{verify_header_name}': {e}"))?;
        Ok(Self {
            forward_client_cert_header,
            cert_header_name,
            verify_header_name,
        })
    }
}

/// TLS listener specification for Pingora `ProxyServer`.
#[derive(Debug, Clone)]
pub struct ProxyTlsListenerConfig {
    pub bind_addr: String,
    pub port: u16,
    pub cert_path: String,
    pub key_path: String,
    pub client_auth: ClientAuthMode,
    pub client_ca_cert: Option<String>,
    pub forwarding: MtlsForwardingPolicy,
}

/// Handle allowing hot-reloading of CA bundles (e.g. on SIGHUP) for live mTLS listeners.
#[derive(Clone)]
pub struct MtlsCaReloader {
    mode: ClientAuthMode,
    ca_path: Option<PathBuf>,
    active_verifier: Arc<RwLock<Arc<dyn ClientCertVerifier>>>,
    ca_verifier: Arc<RwLock<Option<Arc<dyn ClientCertVerifier>>>>,
}

impl MtlsCaReloader {
    /// Reload the configured CA bundle from disk and swap the live verifier atomically.
    pub fn reload(&self) -> Result<(), String> {
        let Some(ref path) = self.ca_path else {
            return Ok(());
        };
        let roots = load_ca_root_store(path)?;
        let (verifier, ca_verifier) = build_client_cert_verifiers(self.mode, Some(roots))?
            .ok_or_else(|| "cannot reload CA for ClientAuthMode::None".to_string())?;
        if let Ok(mut guard) = self.active_verifier.write() {
            *guard = verifier;
        }
        if let Ok(mut guard) = self.ca_verifier.write() {
            *guard = ca_verifier;
        }
        tracing::info!(
            ca_path = %path.display(),
            mode = ?self.mode,
            "reloaded mTLS client CA bundle"
        );
        Ok(())
    }
}

fn default_crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

/// Load a PEM CA bundle into a `rustls::RootCertStore`. Fails closed if 0 valid certificates exist.
pub fn load_ca_root_store(path: &Path) -> Result<Arc<RootCertStore>, String> {
    let pem = std::fs::read(path)
        .map_err(|e| format!("failed to read client CA bundle {}: {e}", path.display()))?;
    load_ca_root_store_from_pem(&pem)
}

/// Parse PEM CA certificates into a `rustls::RootCertStore`. Fails closed if 0 valid certificates exist.
pub fn load_ca_root_store_from_pem(pem: &[u8]) -> Result<Arc<RootCertStore>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse client CA PEM bundle: {e}"))?;
    if certs.is_empty() {
        return Err("client CA PEM bundle contains no valid certificates".to_string());
    }
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err("client CA PEM bundle contains no parsable X.509 certificates".to_string());
    }
    Ok(Arc::new(roots))
}

/// Custom rustls `ClientCertVerifier` for RFC 8705 §2.2 `self_signed_tls_client_auth`
/// (and mixed CA + self-signed `optional_unverified` endpoints).
///
/// Security guarantees:
/// - Validates X.509 DER structure and bounds leaf size to `MAX_CLIENT_CERT_DER_BYTES` (16 KiB).
/// - Rejects expired or not-yet-valid certificates (`NotValidYet` / `Expired`).
/// - Always verifies TLS 1.2 / TLS 1.3 `CertificateVerify` signatures using the leaf public key
///   (cryptographic proof-of-possession of the private key is mandatory).
#[derive(Debug)]
pub struct OptionalUnverifiedClientCertVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl OptionalUnverifiedClientCertVerifier {
    pub fn new(provider: Arc<CryptoProvider>) -> Self {
        Self {
            algs: provider.signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for OptionalUnverifiedClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Empty hint list allows clients to present self-signed certificates as
        // well as CA-issued certificates during TLS handshake.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let der = end_entity.as_ref();
        if der.is_empty() || der.len() > MAX_CLIENT_CERT_DER_BYTES {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }

        let (rem, cert) = x509_parser::parse_x509_certificate(der)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
        if !rem.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }

        let now_secs = i64::try_from(now.as_secs())
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::Expired))?;
        let validity = cert.validity();
        if now_secs < validity.not_before.timestamp() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidYet,
            ));
        }
        if now_secs > validity.not_after.timestamp() {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Expired));
        }

        // Ensure rustls-webpki can parse the certificate & public key before PoP verification.
        webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;

        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Reloadable wrapper delegating all rustls `ClientCertVerifier` calls to the active verifier.
#[derive(Debug)]
struct ReloadableClientCertVerifier {
    inner: Arc<RwLock<Arc<dyn ClientCertVerifier>>>,
}

impl ReloadableClientCertVerifier {
    fn new(inner: Arc<RwLock<Arc<dyn ClientCertVerifier>>>) -> Self {
        Self { inner }
    }

    fn current(&self) -> Arc<dyn ClientCertVerifier> {
        self.inner
            .read()
            .expect("mTLS verifier lock poisoned")
            .clone()
    }
}

impl ClientCertVerifier for ReloadableClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        self.current().offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.current().client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Omit static certificate_authorities hints so hot-reloading the CA
        // bundle via SIGHUP never leaves stale pre-rotation DNs that could
        // cause strict TLS clients to withhold certificates signed by the new CA
        // (RFC 8446 §4.2.4 permits an empty hint list).
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.current()
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.current().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.current().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.current().supported_verify_schemes()
    }
}

/// Active handshake client verifier paired with an optional CA-strict verifier
/// used to classify `X-Ssl-Client-Verify` (`SUCCESS` vs `NONE`) in `optional_unverified` mode.
pub type ClientCertVerifierPair = (
    Arc<dyn ClientCertVerifier>,
    Option<Arc<dyn ClientCertVerifier>>,
);

/// Build `(handshake_verifier, optional_ca_verifier)` for a given `ClientAuthMode`.
pub fn build_client_cert_verifiers(
    mode: ClientAuthMode,
    ca_roots: Option<Arc<RootCertStore>>,
) -> Result<Option<ClientCertVerifierPair>, String> {
    let provider = default_crypto_provider();
    match mode {
        ClientAuthMode::None => Ok(None),
        ClientAuthMode::Required => {
            let roots = ca_roots.ok_or_else(|| {
                "ClientAuthMode::Required requires a client CA bundle".to_string()
            })?;
            let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider)
                .build()
                .map_err(|e| format!("failed to build required mTLS client verifier: {e}"))?;
            Ok(Some((verifier.clone(), Some(verifier))))
        }
        ClientAuthMode::Optional => {
            let roots = ca_roots.ok_or_else(|| {
                "ClientAuthMode::Optional requires a client CA bundle".to_string()
            })?;
            let verifier = WebPkiClientVerifier::builder_with_provider(roots, provider)
                .allow_unauthenticated()
                .build()
                .map_err(|e| format!("failed to build optional mTLS client verifier: {e}"))?;
            Ok(Some((verifier.clone(), Some(verifier))))
        }
        ClientAuthMode::OptionalUnverified => {
            let ca_verifier: Option<Arc<dyn ClientCertVerifier>> = match ca_roots {
                Some(roots) => {
                    let v = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
                        .build()
                        .map_err(|e| {
                            format!("failed to build optional_unverified CA verifier: {e}")
                        })?;
                    Some(v)
                }
                None => None,
            };
            let verifier: Arc<dyn ClientCertVerifier> =
                Arc::new(OptionalUnverifiedClientCertVerifier::new(provider));
            Ok(Some((verifier, ca_verifier)))
        }
    }
}

/// Post-handshake callback that captures the peer leaf X.509 certificate and
/// verification status into Pingora's `SslDigest` extension.
pub struct MtlsHandshakeCallback {
    mode: ClientAuthMode,
    ca_verifier: Arc<RwLock<Option<Arc<dyn ClientCertVerifier>>>>,
}

#[async_trait]
impl TlsAccept for MtlsHandshakeCallback {
    async fn handshake_complete_callback(
        &self,
        tls: &TlsRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        let chain = tls.peer_cert_chain_der()?;
        let (leaf, intermediates) = chain.split_first()?;
        let der = leaf.as_ref();
        if der.is_empty() || der.len() > MAX_CLIENT_CERT_DER_BYTES {
            tracing::warn!(
                der_len = der.len(),
                max = MAX_CLIENT_CERT_DER_BYTES,
                "dropping oversized peer client certificate before RFC 9440 forwarding"
            );
            return None;
        }
        let verified = match self.mode {
            ClientAuthMode::Required | ClientAuthMode::Optional => true,
            ClientAuthMode::OptionalUnverified => self
                .ca_verifier
                .read()
                .ok()
                .and_then(|g| g.clone())
                .is_some_and(|v| {
                    v.verify_client_cert(leaf, intermediates, UnixTime::now())
                        .is_ok()
                }),
            ClientAuthMode::None => false,
        };
        Some(Arc::new(PeerClientCert::new(der.to_vec(), verified)))
    }
}

/// Build Pingora `TlsSettings` (and an optional hot-reload handle for CA rotation).
pub fn build_pingora_tls_settings(
    cert_path: &str,
    key_path: &str,
    mode: ClientAuthMode,
    ca_cert_path: Option<&str>,
) -> Result<(TlsSettings, Option<MtlsCaReloader>), String> {
    if mode == ClientAuthMode::None {
        let mut settings = TlsSettings::intermediate(cert_path, key_path)
            .map_err(|e| format!("failed to load TLS settings: {e}"))?;
        settings.enable_h2();
        return Ok((settings, None));
    }

    let ca_roots = match ca_cert_path {
        Some(path) => Some(load_ca_root_store(Path::new(path))?),
        None => None,
    };
    let (verifier, ca_verifier) = build_client_cert_verifiers(mode, ca_roots)?
        .ok_or_else(|| "missing verifier for non-None ClientAuthMode".to_string())?;

    let active_verifier = Arc::new(RwLock::new(verifier));
    let shared_ca_verifier = Arc::new(RwLock::new(ca_verifier));

    let reloadable = Arc::new(ReloadableClientCertVerifier::new(Arc::clone(
        &active_verifier,
    )));
    let callback = MtlsHandshakeCallback {
        mode,
        ca_verifier: Arc::clone(&shared_ca_verifier),
    };

    let mut settings = TlsSettings::with_callbacks(Box::new(callback))
        .map_err(|e| format!("failed to initialize mTLS callbacks: {e}"))?;
    settings
        .set_certificate_chain_file(cert_path)
        .map_err(|e| format!("failed to set TLS certificate chain '{cert_path}': {e}"))?;
    settings
        .set_private_key_file(key_path)
        .map_err(|e| format!("failed to set TLS private key '{key_path}': {e}"))?;
    settings.set_client_cert_verifier(reloadable);
    settings.enable_h2();

    let reloader = MtlsCaReloader {
        mode,
        ca_path: ca_cert_path.map(PathBuf::from),
        active_verifier,
        ca_verifier: shared_ca_verifier,
    };

    Ok((settings, Some(reloader)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use pingora_core::protocols::l4::stream::Stream as L4Stream;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, SignatureScheme};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct TestTempDir(PathBuf);
    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "wasm-cloud-{prefix}-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // Minimal ECDSA P-256 X.509 v3 builder for real TLS handshake tests.
    const OID_EC_PUB: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_KU: &[u8] = &[0x55, 0x1d, 0x0f];
    const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
    const OID_BC: &[u8] = &[0x55, 0x1d, 0x13];
    const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
    const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else if n <= 0xff {
            out.push(0x81);
            out.push(n as u8);
        } else {
            out.push(0x82);
            out.push((n >> 8) as u8);
            out.push((n & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }
    fn seq(items: &[&[u8]]) -> Vec<u8> {
        let mut c = Vec::new();
        for i in items {
            c.extend_from_slice(i);
        }
        tlv(0x30, &c)
    }
    fn int_pos(bytes: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        if bytes[0] & 0x80 != 0 {
            v.push(0);
        }
        v.extend_from_slice(bytes);
        tlv(0x02, &v)
    }
    fn bits(unused: u8, bytes: &[u8]) -> Vec<u8> {
        let mut c = vec![unused];
        c.extend_from_slice(bytes);
        tlv(0x03, &c)
    }
    fn cn_name(cn: &str) -> Vec<u8> {
        let atv = seq(&[&tlv(0x06, OID_CN), &tlv(0x0c, cn.as_bytes())]);
        let rdn = tlv(0x31, &atv);
        seq(&[&rdn])
    }
    fn utc_time(secs_since_epoch: u64) -> Vec<u8> {
        let days = (secs_since_epoch / 86_400) as i64;
        let rem = secs_since_epoch % 86_400;
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let mut year = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        if month <= 2 {
            year += 1;
        }
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            rem / 3_600,
            (rem % 3_600) / 60,
            rem % 60
        );
        tlv(0x17, s.as_bytes())
    }
    fn ext(oid: &[u8], crit: bool, val: &[u8]) -> Vec<u8> {
        let o = tlv(0x06, oid);
        let oct = tlv(0x04, val);
        if crit {
            seq(&[&o, &tlv(0x01, &[0xff]), &oct])
        } else {
            seq(&[&o, &oct])
        }
    }
    fn pem(label: &str, der: &[u8]) -> String {
        let mut s = format!("-----BEGIN {label}-----\n");
        for chunk in STANDARD.encode(der).as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(chunk).unwrap());
            s.push('\n');
        }
        s.push_str(&format!("-----END {label}-----\n"));
        s
    }

    struct CertAndKey {
        cert_der: Vec<u8>,
        key_pkcs8: Vec<u8>,
        subject_der: Vec<u8>,
        keypair: EcdsaKeyPair,
    }

    fn issue_cert(
        cn: &str,
        issuer: Option<&CertAndKey>,
        is_ca: bool,
        eku_oid: Option<&[u8]>,
        dns_san: Option<&str>,
        not_before_secs: u64,
        not_after_secs: u64,
    ) -> CertAndKey {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let subject = cn_name(cn);
        let issuer_name = issuer.map(|i| i.subject_der.as_slice()).unwrap_or(&subject);
        let signer = issuer.map(|i| &i.keypair).unwrap_or(&kp);
        let mut serial = [0u8; 8];
        rng.fill(&mut serial).unwrap();
        serial[0] = (serial[0] & 0x7f) | 0x01;

        let ver = tlv(0xa0, &int_pos(&[2]));
        let ser = int_pos(&serial);
        let alg = seq(&[&tlv(0x06, OID_ECDSA_SHA256)]);
        let val = seq(&[&utc_time(not_before_secs), &utc_time(not_after_secs)]);
        let spki = seq(&[
            &seq(&[&tlv(0x06, OID_EC_PUB), &tlv(0x06, OID_P256)]),
            &bits(0, kp.public_key().as_ref()),
        ]);
        let mut exts = vec![ext(
            OID_BC,
            true,
            &if is_ca {
                seq(&[&tlv(0x01, &[0xff])])
            } else {
                seq(&[])
            },
        )];
        exts.push(ext(
            OID_KU,
            true,
            &if is_ca {
                bits(1, &[0x06])
            } else {
                bits(7, &[0x80])
            },
        ));
        if let Some(eku) = eku_oid {
            exts.push(ext(OID_EKU, false, &seq(&[&tlv(0x06, eku)])));
        }
        if let Some(dns) = dns_san {
            exts.push(ext(OID_SAN, false, &seq(&[&tlv(0x82, dns.as_bytes())])));
        }
        let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        let exts_der = tlv(0xa3, &seq(&ext_refs));
        let tbs = seq(&[
            &ver,
            &ser,
            &alg,
            issuer_name,
            &val,
            &subject,
            &spki,
            &exts_der,
        ]);
        let sig = signer.sign(&rng, &tbs).unwrap();
        let cert_der = seq(&[&tbs, &alg, &bits(0, sig.as_ref())]);
        CertAndKey {
            cert_der,
            key_pkcs8: pkcs8.as_ref().to_vec(),
            subject_der: subject,
            keypair: kp,
        }
    }

    pub(crate) struct TestLocalhostPki {
        pub(crate) ca_pem: String,
        pub(crate) server_cert_der: Vec<u8>,
        pub(crate) server_key_pkcs8: Vec<u8>,
    }

    pub(crate) fn issue_test_localhost_pki() -> TestLocalhostPki {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ca = issue_cert(
            "test-oidc-ca",
            None,
            true,
            None,
            None,
            now - 60,
            now + 86400,
        );
        let server = issue_cert(
            "localhost",
            Some(&ca),
            false,
            Some(OID_SERVER_AUTH),
            Some("localhost"),
            now - 60,
            now + 86400,
        );
        TestLocalhostPki {
            ca_pem: pem("CERTIFICATE", &ca.cert_der),
            server_cert_der: server.cert_der,
            server_key_pkcs8: server.key_pkcs8,
        }
    }

    async fn run_handshake(
        acceptor: &pingora::listeners::tls::Acceptor,
        server_ca: &CertAndKey,
        client_identity: Option<&CertAndKey>,
    ) -> Result<Option<PeerClientCert>, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(server_ca.cert_der.clone()))
            .unwrap();
        let provider = default_crypto_provider();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let client_cfg = match client_identity {
            Some(id) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(id.cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key_pkcs8.clone())),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };

        let client_task = tokio::spawn(async move {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let mut tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), stream)
                .await
                .map_err(|e| format!("client handshake failed: {e}"))?;
            tls.write_all(b"ping").await.map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            Ok::<_, String>(buf)
        });

        let (tcp, _) = listener.accept().await.unwrap();
        let stream: L4Stream = tcp.into();
        let server_res = acceptor.tls_handshake(stream).await;
        match server_res {
            Ok(mut tls_stream) => {
                let peer_cert = tls_stream
                    .ssl_digest()
                    .and_then(|d| d.extension.get::<PeerClientCert>().cloned());
                let mut buf = [0u8; 4];
                if tls_stream.read_exact(&mut buf).await.is_ok() {
                    let _ = tls_stream.write_all(b"pong").await;
                    let _ = tls_stream.flush().await;
                }
                let client_res = client_task.await.unwrap();
                client_res?;
                Ok(peer_cert)
            }
            Err(err) => {
                let _ = client_task.await;
                Err(format!("server handshake failed: {err}"))
            }
        }
    }

    #[test]
    fn rfc9440_format_parse_x5t_s256_and_debug_redaction_contract() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let ca = issue_cert("test-ca", None, true, None, None, now - 60, now + 3600);
        let client = issue_cert(
            "client-a",
            Some(&ca),
            false,
            Some(OID_CLIENT_AUTH),
            None,
            now - 60,
            now + 3600,
        );

        let peer = PeerClientCert::new(client.cert_der.clone(), true);
        let header = peer.rfc9440_header_value().unwrap();
        assert!(header.starts_with(':') && header.ends_with(':'));
        let decoded = parse_rfc9440_client_cert(header).unwrap();
        assert_eq!(decoded, client.cert_der);
        // RFC 9440 / RFC 8941 optional structured-field parameters after closing ':'.
        let with_params = format!("{header};sf-param=1");
        assert_eq!(
            parse_rfc9440_client_cert(&with_params).unwrap(),
            client.cert_der
        );
        assert!(parse_rfc9440_client_cert(&format!("{header}garbage")).is_err());

        // RFC 8705 §3 x5t#S256 must match base64url_nopad(SHA-256(DER)).
        let expected_thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(&client.cert_der));
        assert_eq!(peer.x5t_s256(), expected_thumbprint);
        assert_eq!(compute_x5t_s256(&decoded), expected_thumbprint);
        assert_eq!(peer.verify_header_value(), "SUCCESS");

        // Debug must never leak raw DER or RFC 9440 header string.
        let dbg = format!("{peer:?}");
        assert!(!dbg.contains(header));
        assert!(dbg.contains(&expected_thumbprint));

        // Oversized (> 16 KiB) DER is rejected.
        let oversized = vec![0x30u8; MAX_CLIENT_CERT_DER_BYTES + 1];
        assert!(format_rfc9440_client_cert(&oversized).is_none());
        assert!(parse_rfc9440_client_cert("not-a-byte-sequence").is_err());
    }

    #[tokio::test]
    async fn mtls_required_optional_optional_unverified_and_ca_reload() {
        let dir = TestTempDir::new("mtls-handshake");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let ca1 = issue_cert("ca-1", None, true, None, None, now - 60, now + 86400);
        let ca2 = issue_cert("ca-2", None, true, None, None, now - 60, now + 86400);
        let server = issue_cert(
            "localhost",
            Some(&ca1),
            false,
            Some(OID_SERVER_AUTH),
            Some("localhost"),
            now - 60,
            now + 86400,
        );
        let client_ca1 = issue_cert(
            "worker-1",
            Some(&ca1),
            false,
            Some(OID_CLIENT_AUTH),
            None,
            now - 60,
            now + 86400,
        );
        let client_ca2 = issue_cert(
            "worker-2",
            Some(&ca2),
            false,
            Some(OID_CLIENT_AUTH),
            None,
            now - 60,
            now + 86400,
        );
        let client_self_signed = issue_cert(
            "self-signed-client",
            None,
            false,
            Some(OID_CLIENT_AUTH),
            None,
            now - 60,
            now + 86400,
        );
        let client_expired = issue_cert(
            "expired-client",
            None,
            false,
            Some(OID_CLIENT_AUTH),
            None,
            now - 7200,
            now - 3600,
        );

        let server_cert_path = dir.path().join("server.crt");
        let server_key_path = dir.path().join("server.key");
        let ca_path = dir.path().join("client-ca.crt");
        std::fs::write(&server_cert_path, pem("CERTIFICATE", &server.cert_der)).unwrap();
        std::fs::write(&server_key_path, pem("PRIVATE KEY", &server.key_pkcs8)).unwrap();
        std::fs::write(&ca_path, pem("CERTIFICATE", &ca1.cert_der)).unwrap();

        // 1. Mode Required (RFC 8705 tls_client_auth): CA-signed OK; missing/untrusted rejected.
        let (settings_req, reloader) = build_pingora_tls_settings(
            server_cert_path.to_str().unwrap(),
            server_key_path.to_str().unwrap(),
            ClientAuthMode::Required,
            Some(ca_path.to_str().unwrap()),
        )
        .unwrap();
        let acceptor_req = settings_req.build();
        let peer = run_handshake(&acceptor_req, &ca1, Some(&client_ca1))
            .await
            .expect("CA-signed client must pass required mTLS")
            .expect("PeerClientCert must be populated");
        assert!(peer.verified);
        assert_eq!(peer.verify_header_value(), "SUCCESS");
        assert_eq!(peer.leaf_der, client_ca1.cert_der);

        assert!(
            run_handshake(&acceptor_req, &ca1, None).await.is_err(),
            "missing client cert must fail in required mode"
        );
        assert!(
            run_handshake(&acceptor_req, &ca1, Some(&client_ca2))
                .await
                .is_err(),
            "unknown-CA client cert must fail in required mode"
        );

        // 1b. Live CA hot-reload via MtlsCaReloader: switch trust store to CA2.
        std::fs::write(&ca_path, pem("CERTIFICATE", &ca2.cert_der)).unwrap();
        reloader.expect("reloader must exist").reload().unwrap();
        let peer_ca2 = run_handshake(&acceptor_req, &ca1, Some(&client_ca2))
            .await
            .expect("CA2-signed client must pass after live CA reload")
            .expect("PeerClientCert must be populated");
        assert!(peer_ca2.verified);
        assert_eq!(peer_ca2.leaf_der, client_ca2.cert_der);
        // Restore CA1 for remaining subtests.
        std::fs::write(&ca_path, pem("CERTIFICATE", &ca1.cert_der)).unwrap();

        // 2. Mode Optional: CA-signed OK (verified), anonymous OK (None), untrusted rejected.
        let (settings_opt, _) = build_pingora_tls_settings(
            server_cert_path.to_str().unwrap(),
            server_key_path.to_str().unwrap(),
            ClientAuthMode::Optional,
            Some(ca_path.to_str().unwrap()),
        )
        .unwrap();
        let acceptor_opt = settings_opt.build();
        assert!(run_handshake(&acceptor_opt, &ca1, None)
            .await
            .unwrap()
            .is_none());
        let opt_peer = run_handshake(&acceptor_opt, &ca1, Some(&client_ca1))
            .await
            .unwrap()
            .unwrap();
        assert!(opt_peer.verified);
        assert!(
            run_handshake(&acceptor_opt, &ca1, Some(&client_self_signed))
                .await
                .is_err()
        );

        // 3. Mode OptionalUnverified (RFC 8705 self_signed_tls_client_auth + CA classification):
        //    - CA-signed -> verified = true (SUCCESS)
        //    - self-signed -> verified = false (NONE)
        //    - anonymous -> None
        //    - expired self-signed -> REJECTED at TLS handshake
        let (settings_unv, _) = build_pingora_tls_settings(
            server_cert_path.to_str().unwrap(),
            server_key_path.to_str().unwrap(),
            ClientAuthMode::OptionalUnverified,
            Some(ca_path.to_str().unwrap()),
        )
        .unwrap();
        let acceptor_unv = settings_unv.build();
        assert!(run_handshake(&acceptor_unv, &ca1, None)
            .await
            .unwrap()
            .is_none());

        let unv_ca = run_handshake(&acceptor_unv, &ca1, Some(&client_ca1))
            .await
            .unwrap()
            .unwrap();
        assert!(unv_ca.verified);
        assert_eq!(unv_ca.verify_header_value(), "SUCCESS");

        let unv_self = run_handshake(&acceptor_unv, &ca1, Some(&client_self_signed))
            .await
            .unwrap()
            .unwrap();
        assert!(!unv_self.verified);
        assert_eq!(unv_self.verify_header_value(), "NONE");
        assert_eq!(unv_self.leaf_der, client_self_signed.cert_der);

        assert!(
            run_handshake(&acceptor_unv, &ca1, Some(&client_expired))
                .await
                .is_err(),
            "expired self-signed client certificate must fail TLS handshake"
        );

        // 4. Proof-of-possession check over a live TLS handshake: an attacker
        //    presenting `client_self_signed`'s certificate paired with a different
        //    private key MUST fail the TLS CertificateVerify signature check.
        let attacker_key = issue_cert(
            "attacker",
            None,
            false,
            Some(OID_CLIENT_AUTH),
            None,
            now - 60,
            now + 86400,
        );
        #[derive(Debug)]
        struct MismatchedKeyResolver(Arc<rustls::sign::CertifiedKey>);
        impl rustls::client::ResolvesClientCert for MismatchedKeyResolver {
            fn resolve(
                &self,
                _root_hint_subjects: &[&[u8]],
                _sigschemes: &[SignatureScheme],
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
            fn has_certs(&self) -> bool {
                true
            }
        }
        let provider = default_crypto_provider();
        let wrong_signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                attacker_key.key_pkcs8.clone(),
            )))
            .unwrap();
        let mismatched = Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(client_self_signed.cert_der.clone())],
            wrong_signing_key,
        ));
        let mut server_roots = RootCertStore::empty();
        server_roots
            .add(CertificateDer::from(ca1.cert_der.clone()))
            .unwrap();
        let bad_client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(server_roots)
            .with_client_cert_resolver(Arc::new(MismatchedKeyResolver(mismatched)));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bad_client = tokio::spawn(async move {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(bad_client_cfg));
            let res = connector
                .connect(ServerName::try_from("localhost").unwrap(), stream)
                .await;
            if let Ok(mut tls) = res {
                let mut buf = [0u8; 4];
                let _ = tls.write_all(b"ping").await;
                let _ = tls.read_exact(&mut buf).await;
            }
        });
        let (tcp, _) = listener.accept().await.unwrap();
        let server_pop_res = acceptor_unv.tls_handshake(L4Stream::from(tcp)).await;
        let _ = bad_client.await;
        assert!(
            server_pop_res.is_err(),
            "client certificate presented without matching private key (failed PoP) must fail TLS handshake"
        );
    }
}
