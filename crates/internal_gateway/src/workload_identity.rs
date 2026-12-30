//! Host-managed ephemeral X.509 workload identities for internal mesh traffic
//! (RFC 8705 / RFC 9440).
//!
//! Each admitted WASI workload receives a host-signed ECDSA P-256 X.509 v3 leaf
//! certificate carrying a canonical SPIFFE URI SAN:
//! `spiffe://<trust-domain>/ns/<namespace>/app/<name>:<version>`.
//!
//! Private key material is generated strictly on the host and never enters any
//! WASI guest sandbox. The internal gateway strips any guest-supplied
//! `Client-Cert` / `X-Ssl-Client-Verify` headers and injects the authoritative
//! workload certificate when the target route enables `forward_workload_mtls`.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CA_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const CA_ROTATE_BEFORE: Duration = Duration::from_secs(24 * 3600);
const WORKLOAD_TTL: Duration = Duration::from_secs(24 * 3600);
const RENEW_BEFORE: Duration = Duration::from_secs(3600);

/// Cached host-managed X.509 workload certificate (public leaf DER only; no private key retained).
#[derive(Clone)]
pub struct WorkloadCert {
    pub app_id: String,
    pub spiffe_id: String,
    pub leaf_der: Vec<u8>,
    pub rfc9440_header: String,
    pub x5t_s256: String,
    pub expires_at: SystemTime,
}

impl std::fmt::Debug for WorkloadCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkloadCert")
            .field("app_id", &self.app_id)
            .field("spiffe_id", &self.spiffe_id)
            .field("der_len", &self.leaf_der.len())
            .field("x5t_s256", &self.x5t_s256)
            .finish()
    }
}

struct CaState {
    ca_key: EcdsaKeyPair,
    ca_subject_der: Vec<u8>,
    ca_cert_der: Vec<u8>,
    not_after: SystemTime,
}

/// Ephemeral host-side Certificate Authority issuing X.509 v3 workload identities
/// for authenticated East-West calls traversing `InternalGateway`.
///
/// The internal ECDSA P-256 CA is initialized lazily on first use so nodes and
/// tests that do not enable `forward_workload_mtls` incur zero keygen cost, and
/// rotates proactively 24 hours before expiry so long-running nodes never mint
/// certificates under an expired CA.
pub struct WorkloadCertAuthority {
    trust_domain: String,
    ca_state: RwLock<Option<Arc<CaState>>>,
    rng: SystemRandom,
    cache: Mutex<HashMap<String, WorkloadCert>>,
}

impl WorkloadCertAuthority {
    /// Create a lazy ephemeral ECDSA P-256 CA for the given trust domain
    /// (e.g. `"cluster.local"`).
    pub fn new(trust_domain: impl Into<String>) -> Result<Self, String> {
        let trust_domain = trust_domain.into();
        if trust_domain.is_empty()
            || !trust_domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(format!("invalid workload trust domain '{trust_domain}'"));
        }

        Ok(Self {
            trust_domain,
            ca_state: RwLock::new(None),
            rng: SystemRandom::new(),
            cache: Mutex::new(HashMap::new()),
        })
    }

    fn ca_is_usable(state: &CaState, now: SystemTime) -> bool {
        state
            .not_after
            .duration_since(now)
            .is_ok_and(|rem| rem > CA_ROTATE_BEFORE)
    }

    fn ca_state(&self) -> Result<Arc<CaState>, String> {
        let now = SystemTime::now();
        if let Ok(guard) = self.ca_state.read() {
            if let Some(ref state) = *guard {
                if Self::ca_is_usable(state, now) {
                    return Ok(Arc::clone(state));
                }
            }
        }

        let mut guard = self
            .ca_state
            .write()
            .map_err(|_| "internal workload CA lock poisoned".to_string())?;
        if let Some(ref state) = *guard {
            if Self::ca_is_usable(state, now) {
                return Ok(Arc::clone(state));
            }
        }

        let rotating = guard.is_some();
        let ca_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.rng)
            .map_err(|e| format!("failed to generate internal CA keypair: {e}"))?;
        let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8.as_ref())
            .map_err(|e| format!("failed to parse internal CA keypair: {e}"))?;

        let ca_cn = format!("wasm-cloud-platform-ca.{}", self.trust_domain);
        let ca_subject_der = encode_cn_name(&ca_cn);
        let not_before = now
            .checked_sub(Duration::from_secs(60))
            .unwrap_or(UNIX_EPOCH);
        let not_after = now + CA_TTL;
        let serial = random_serial(&self.rng)?;

        let ca_cert_der = build_x509_v3_cert(
            &serial,
            &ca_subject_der,
            &ca_subject_der,
            not_before,
            not_after,
            ca_key.public_key().as_ref(),
            &ca_key,
            &self.rng,
            true,
            None,
        )?;

        let state = Arc::new(CaState {
            ca_key,
            ca_subject_der,
            ca_cert_der,
            not_after,
        });
        *guard = Some(Arc::clone(&state));
        if rotating {
            if let Ok(mut cache) = self.cache.lock() {
                cache.clear();
            }
            tracing::info!(
                trust_domain = %self.trust_domain,
                "rotated ephemeral internal workload CA and cleared leaf cache"
            );
        }
        Ok(state)
    }

    /// SPIFFE trust domain configured for this CA.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Raw DER bytes of the node's active internal root CA certificate.
    pub fn ca_cert_der(&self) -> Vec<u8> {
        self.ca_state()
            .expect("internal workload CA initialization failed")
            .ca_cert_der
            .clone()
    }

    /// PEM-encoded active internal root CA certificate.
    pub fn ca_cert_pem(&self) -> String {
        encode_pem("CERTIFICATE", &self.ca_cert_der())
    }

    /// Format the canonical SPIFFE URI SAN for an admitted workload `app_id`.
    pub fn spiffe_id_for_app(&self, app_id: &str) -> String {
        let (namespace, workload) = match app_id.split_once('/') {
            Some((ns, rest)) => (ns, rest),
            None => ("default", app_id),
        };
        format!(
            "spiffe://{}/ns/{}/app/{}",
            self.trust_domain, namespace, workload
        )
    }

    /// Return a cached (or freshly minted) X.509 workload leaf certificate for
    /// `app_id`. Automatically rotates certificates within 1 hour of expiry and
    /// clamps leaf validity to the signing CA's `not_after`.
    pub fn cert_for_app(&self, app_id: &str) -> Result<WorkloadCert, String> {
        let ca = self.ca_state()?;
        let now = SystemTime::now();
        if let Ok(guard) = self.cache.lock() {
            if let Some(existing) = guard.get(app_id) {
                if existing
                    .expires_at
                    .duration_since(now)
                    .is_ok_and(|rem| rem > RENEW_BEFORE)
                {
                    return Ok(existing.clone());
                }
            }
        }

        let spiffe_id = self.spiffe_id_for_app(app_id);
        let leaf_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.rng)
            .map_err(|e| format!("failed to generate workload keypair: {e}"))?;
        let leaf_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, leaf_pkcs8.as_ref())
                .map_err(|e| format!("failed to parse workload keypair: {e}"))?;

        let not_before = now
            .checked_sub(Duration::from_secs(60))
            .unwrap_or(UNIX_EPOCH);
        let expires_at = (now + WORKLOAD_TTL).min(ca.not_after);
        let serial = random_serial(&self.rng)?;
        let subject_der = encode_cn_name(app_id);

        let leaf_der = build_x509_v3_cert(
            &serial,
            &ca.ca_subject_der,
            &subject_der,
            not_before,
            expires_at,
            leaf_key.public_key().as_ref(),
            &ca.ca_key,
            &self.rng,
            false,
            Some(&spiffe_id),
        )?;
        // Drop private key material immediately; only public DER is cached.
        drop(leaf_key);
        drop(leaf_pkcs8);

        let rfc9440_header =
            proxy::tls::format_rfc9440_client_cert(&leaf_der).ok_or_else(|| {
                "minted workload certificate exceeded 16 KiB RFC 9440 limit".to_string()
            })?;
        let x5t_s256 = proxy::tls::compute_x5t_s256(&leaf_der);

        let cert = WorkloadCert {
            app_id: app_id.to_string(),
            spiffe_id,
            leaf_der,
            rfc9440_header,
            x5t_s256,
            expires_at,
        };

        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(app_id.to_string(), cert.clone());
        }
        Ok(cert)
    }
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn random_serial(rng: &SystemRandom) -> Result<Vec<u8>, String> {
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| "failed to generate certificate serial".to_string())?;
    // Ensure positive non-zero DER integer (clear MSB, set LSB).
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    Ok(bytes.to_vec())
}

// ---------------------------------------------------------------------------
// Minimal RFC 5280 ASN.1 DER X.509 v3 encoder (ECDSA P-256 / SHA-256)
// ---------------------------------------------------------------------------

// OIDs (already encoded in DER value form)
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]; // 1.3.6.1.5.5.7.3.2

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_sequence(items: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for item in items {
        content.extend_from_slice(item);
    }
    der_tlv(0x30, &content)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for item in items {
        content.extend_from_slice(item);
    }
    der_tlv(0x31, &content)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[0u8],
    };
    let mut val = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        val.push(0x00);
    }
    val.extend_from_slice(trimmed);
    der_tlv(0x02, &val)
}

fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(unused_bits);
    content.extend_from_slice(bytes);
    der_tlv(0x03, &content)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bool_true() -> Vec<u8> {
    der_tlv(0x01, &[0xff])
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

fn der_time(time: SystemTime) -> Result<Vec<u8>, String> {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "certificate time before unix epoch".to_string())?
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil_from_days (exact proleptic Gregorian UTC date).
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

    if (1950..=2049).contains(&year) {
        let formatted = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(der_tlv(0x17, formatted.as_bytes())) // UTCTime
    } else {
        let formatted = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, month, day, hour, minute, second
        );
        Ok(der_tlv(0x18, formatted.as_bytes())) // GeneralizedTime
    }
}

fn encode_cn_name(cn: &str) -> Vec<u8> {
    let atv = der_sequence(&[&der_oid(OID_COMMON_NAME), &der_utf8_string(cn)]);
    let rdn = der_set(&[&atv]);
    der_sequence(&[&rdn])
}

fn encode_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let octets = der_octet_string(value);
    if critical {
        let crit = der_bool_true();
        der_sequence(&[&oid_der, &crit, &octets])
    } else {
        der_sequence(&[&oid_der, &octets])
    }
}

#[allow(clippy::too_many_arguments)]
fn build_x509_v3_cert(
    serial: &[u8],
    issuer_der: &[u8],
    subject_der: &[u8],
    not_before: SystemTime,
    not_after: SystemTime,
    subject_pubkey_uncompressed: &[u8],
    signing_key: &EcdsaKeyPair,
    rng: &SystemRandom,
    is_ca: bool,
    spiffe_san_uri: Option<&str>,
) -> Result<Vec<u8>, String> {
    // version [0] EXPLICIT INTEGER v3 (2)
    let version = der_explicit(0, &der_integer_positive(&[2]));
    let serial_der = der_integer_positive(serial);
    let sig_alg = der_sequence(&[&der_oid(OID_ECDSA_WITH_SHA256)]);

    let validity = der_sequence(&[&der_time(not_before)?, &der_time(not_after)?]);

    // SubjectPublicKeyInfo for ECDSA P-256
    let spki_alg = der_sequence(&[&der_oid(OID_EC_PUBLIC_KEY), &der_oid(OID_PRIME256V1)]);
    let spki_bits = der_bit_string(0, subject_pubkey_uncompressed);
    let spki = der_sequence(&[&spki_alg, &spki_bits]);

    // X.509 v3 Extensions
    let mut ext_list = Vec::new();
    let bc_value = if is_ca {
        let ca_true = der_bool_true();
        der_sequence(&[&ca_true])
    } else {
        der_sequence(&[])
    };
    ext_list.push(encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_value));

    let ku_bits = if is_ca {
        // keyCertSign (bit 5) | cRLSign (bit 6) => 0x06 with 1 unused bit
        der_bit_string(1, &[0x06])
    } else {
        // digitalSignature (bit 0) => 0x80 with 7 unused bits
        der_bit_string(7, &[0x80])
    };
    ext_list.push(encode_extension(OID_KEY_USAGE, true, &ku_bits));

    if !is_ca {
        let eku_val = der_sequence(&[&der_oid(OID_EKU_CLIENT_AUTH)]);
        ext_list.push(encode_extension(OID_EXT_KEY_USAGE, false, &eku_val));
    }

    if let Some(uri) = spiffe_san_uri {
        // GeneralName uniformResourceIdentifier [6] IMPLICIT IA5String
        let uri_gn = der_tlv(0x86, uri.as_bytes());
        let san_val = der_sequence(&[&uri_gn]);
        ext_list.push(encode_extension(OID_SUBJECT_ALT_NAME, false, &san_val));
    }

    let ext_refs: Vec<&[u8]> = ext_list.iter().map(Vec::as_slice).collect();
    let extensions = der_explicit(3, &der_sequence(&ext_refs));

    let tbs = der_sequence(&[
        &version,
        &serial_der,
        &sig_alg,
        issuer_der,
        &validity,
        subject_der,
        &spki,
        &extensions,
    ]);

    let sig = signing_key
        .sign(rng, &tbs)
        .map_err(|_| "failed to sign X.509 certificate".to_string())?;
    let sig_bits = der_bit_string(0, sig.as_ref());

    Ok(der_sequence(&[&tbs, &sig_alg, &sig_bits]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, UnixTime};
    use rustls::server::WebPkiClientVerifier;
    use rustls::RootCertStore;
    use std::sync::Arc;

    #[test]
    fn workload_ca_mints_webpki_valid_spiffe_client_cert_and_caches_thumbprint() {
        let ca = WorkloadCertAuthority::new("cluster.local").unwrap();
        let cert1 = ca.cert_for_app("agents/activity-worker:v4").unwrap();
        let cert2 = ca.cert_for_app("agents/activity-worker:v4").unwrap();

        // Stable identity & x5t#S256 across calls (required for RFC 8705 cnf binding).
        assert_eq!(cert1.x5t_s256, cert2.x5t_s256);
        assert_eq!(cert1.rfc9440_header, cert2.rfc9440_header);
        assert_eq!(
            cert1.spiffe_id,
            "spiffe://cluster.local/ns/agents/app/activity-worker:v4"
        );

        // Verify RFC 9440 round-trip & x5t#S256.
        let decoded_der = proxy::tls::parse_rfc9440_client_cert(&cert1.rfc9440_header).unwrap();
        assert_eq!(decoded_der, cert1.leaf_der);
        assert_eq!(proxy::tls::compute_x5t_s256(&decoded_der), cert1.x5t_s256);

        // Verify X.509 v3 structure and SPIFFE SAN via x509-parser.
        let (rem, parsed) = x509_parser::parse_x509_certificate(&cert1.leaf_der).unwrap();
        assert!(rem.is_empty());
        let san = parsed
            .subject_alternative_name()
            .unwrap()
            .expect("SAN extension must exist");
        let uris: Vec<&str> = san
            .value
            .general_names
            .iter()
            .filter_map(|gn| match gn {
                x509_parser::extensions::GeneralName::URI(u) => Some(*u),
                _ => None,
            })
            .collect();
        assert_eq!(
            uris,
            vec!["spiffe://cluster.local/ns/agents/app/activity-worker:v4"]
        );

        // Verify full WebPKI clientAuth chain validation against the internal CA.
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca.ca_cert_der())).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        verifier
            .verify_client_cert(
                &CertificateDer::from(cert1.leaf_der.clone()),
                &[],
                UnixTime::now(),
            )
            .expect("minted workload cert must pass rustls WebPkiClientVerifier");
    }

    #[test]
    fn workload_ca_rotates_proactively_and_clears_leaf_cache() {
        let ca = WorkloadCertAuthority::new("cluster.local").unwrap();
        let cert_before = ca.cert_for_app("agents/worker:v1").unwrap();
        let ca_der_before = ca.ca_cert_der();

        // Simulate the CA approaching expiry (< 24h remaining).
        {
            let mut guard = ca.ca_state.write().unwrap();
            let old = guard.take().unwrap();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &ca.rng).unwrap();
            let expiring = CaState {
                ca_key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref())
                    .unwrap(),
                ca_subject_der: old.ca_subject_der.clone(),
                ca_cert_der: old.ca_cert_der.clone(),
                not_after: SystemTime::now() + Duration::from_secs(600),
            };
            *guard = Some(Arc::new(expiring));
        }

        let cert_after = ca.cert_for_app("agents/worker:v1").unwrap();
        let ca_der_after = ca.ca_cert_der();

        assert_ne!(
            ca_der_before, ca_der_after,
            "CA must rotate within 24h of expiry"
        );
        assert_ne!(
            cert_before.x5t_s256, cert_after.x5t_s256,
            "leaf cache must be invalidated on CA rotation"
        );

        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der_after)).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        verifier
            .verify_client_cert(
                &CertificateDer::from(cert_after.leaf_der),
                &[],
                UnixTime::now(),
            )
            .expect("post-rotation leaf must validate against rotated CA");
    }
}
