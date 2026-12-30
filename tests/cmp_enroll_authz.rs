//! CMP enrollment authorization (issue #50), driven through `post_cmp` with
//! real signed and MAC-protected `ir` messages.
#[allow(dead_code)]
mod common;

use axum::extract::State;
use kipuka::error::KipukaError;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Name, X509NameBuilder};
use synta::{BitStringRef, Integer, ObjectIdentifier, OctetStringRef, RawDer};
use synta_certificate::cmp_types::{PBMParameter, PKIBody, PKIHeader, PKIMessage};
use synta_certificate::crmf_types::{
    CertReqMsg, CertRequest, CertTemplate, POPOSigningKey, ProofOfPossession,
};
use synta_certificate::{AlgorithmIdentifier, GeneralNameSpec};

const DEVICE_A: &str = "device-a.example.test";
const DEVICE_B: &str = "device-b.example.test";
const MAC_REFERENCE: &str = "ref-01@example.test";
const MAC_SECRET: &[u8] = b"synthetic-secret";
/// AlgorithmIdentifier for ecdsa-with-SHA256.
const ECDSA_SHA256: &[u8] = &[0x30, 0x0a, 0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];

/// Frame `bytes` as a DER SEQUENCE, independently of the server's encoder.
fn sequence(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    match bytes.len() {
        n if n < 128 => out.push(n as u8),
        n if n < 256 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(bytes);
    out
}

fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name(cn: &str) -> X509Name {
    let mut builder = X509NameBuilder::new().unwrap();
    builder.append_entry_by_text("CN", cn).unwrap();
    builder.build()
}

fn sign(key: &PKey<Private>, bytes: &[u8]) -> Vec<u8> {
    Signer::new(MessageDigest::sha256(), key)
        .unwrap()
        .sign_oneshot_to_vec(bytes)
        .unwrap()
}

/// `CertReqMessages` asking for `cn` and one dNSName SAN, with a valid
/// signature proof of possession.
fn cert_req_messages(cn: &str, san: &str) -> Vec<u8> {
    let key = new_key();
    let subject = name(cn).to_der().unwrap();
    let spki = key.public_key_to_der().unwrap();
    let mut san_value = vec![0x82, san.len() as u8];
    san_value.extend(san.as_bytes());
    let san_value = sequence(&san_value);

    let cert_req = CertRequest {
        cert_req_id: Integer::from_i64(0),
        cert_template: CertTemplate {
            subject: Some(synta_certificate::Name::from_der(&subject).unwrap()),
            public_key: Some(synta_certificate::SubjectPublicKeyInfo::from_der(&spki).unwrap()),
            extensions: Some(
                vec![synta_certificate::Extension {
                    extn_id: ObjectIdentifier::new(synta_certificate::oids::SUBJECT_ALT_NAME)
                        .unwrap(),
                    critical: None,
                    extn_value: OctetStringRef::new(&san_value),
                }]
                .into(),
            ),
            ..Default::default()
        },
        controls: None,
    };
    let signature = sign(&key, &cert_req.to_der().unwrap());
    let message = CertReqMsg {
        cert_req,
        popo: Some(ProofOfPossession::Signature(POPOSigningKey {
            poposk_input: None,
            algorithm_identifier: AlgorithmIdentifier::from_der(ECDSA_SHA256).unwrap(),
            signature: BitStringRef::new(&signature, 0).unwrap(),
        })),
        reg_info: None,
    };
    sequence(&message.to_der().unwrap())
}

enum Protection<'a> {
    Signed(&'a X509, &'a PKey<Private>),
    Mac,
}

/// An `ir` whose header claims to come from `sender`.
fn ir(sender: &str, protection: Protection<'_>, cn: &str, san: &str) -> Vec<u8> {
    let body = cert_req_messages(cn, san);
    let sender = GeneralNameSpec::rfc822(sender);
    let recipient = GeneralNameSpec::rfc822("ca@example.test");
    let (alg_der, cert_der, key) = match protection {
        Protection::Signed(cert, key) => (
            ECDSA_SHA256.to_vec(),
            Some(cert.to_der().unwrap()),
            key.clone(),
        ),
        Protection::Mac => {
            let salt = b"synthetic-salt";
            let pbm = PBMParameter {
                salt: OctetStringRef::new(salt),
                owf: AlgorithmIdentifier::from_der(&[
                    0x30, 0x0b, 0x06, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1,
                ])
                .unwrap(),
                iteration_count: Integer::from_i64(1),
                mac: AlgorithmIdentifier::from_der(&[
                    0x30, 0x0a, 0x06, 8, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 9,
                ])
                .unwrap(),
            }
            .to_der()
            .unwrap();
            let oid = vec![0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf6, 0x7d, 7, 0x42, 0x0d];
            let derived = openssl::sha::sha256(&[MAC_SECRET, salt].concat());
            (
                sequence(&[oid, pbm].concat()),
                None,
                PKey::hmac(&derived).unwrap(),
            )
        }
    };

    let mut msg = PKIMessage {
        header: PKIHeader {
            pvno: Integer::from_i64(2),
            sender: sender.to_general_name().unwrap(),
            recipient: recipient.to_general_name().unwrap(),
            message_time: None,
            protection_alg: Some(AlgorithmIdentifier::from_der(&alg_der).unwrap()),
            sender_kid: None,
            recip_kid: None,
            transaction_id: Some(OctetStringRef::new(b"synthetic-transaction")),
            sender_nonce: Some(OctetStringRef::new(b"synthetic-nonce")),
            recip_nonce: None,
            free_text: None,
            general_info: None,
        },
        body: PKIBody::Ir(RawDer(&body)),
        protection: None,
        extra_certs: cert_der.as_deref().map(|der| vec![RawDer(der)]),
    };
    let protected = [msg.header.to_der().unwrap(), msg.body.to_der().unwrap()].concat();
    let value = sign(&key, &sequence(&protected));
    msg.protection = Some(BitStringRef::new(&value, 0).unwrap());
    msg.to_der().unwrap()
}

struct Fixture {
    server: common::TestServer,
    /// Signer certificate for `DEVICE_A`, issued by the server's CA.
    cert: X509,
    key: PKey<Private>,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn new(cmp_policy: &str, est: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key_file = dir.path().join("ca.pem");
        let config = toml::from_str(&format!(
            r#"
[database]
url = "sqlite::memory:"
[ca]
key_file = "{}"
cert_file = "/dev/null"
[est]
{est}
[ocsp]
enabled = false
[cmp]
enabled = true
{cmp_policy}
[[cmp.mac_secrets]]
reference = "{MAC_REFERENCE}"
secret_hex = "{}"
"#,
            key_file.display(),
            hex::encode(MAC_SECRET),
        ))
        .unwrap();
        let server = common::TestServer::start_with_config(config).await;
        std::fs::write(&key_file, &server.ca.key_pem).unwrap();

        let ca = X509::from_der(&server.ca.cert_der).unwrap();
        let ca_key = PKey::private_key_from_pem(&server.ca.key_pem).unwrap();
        let key = new_key();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name(DEVICE_A)).unwrap();
        cert.set_issuer_name(ca.subject_name()).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::from_unix(1).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns(DEVICE_A)
            .build(&cert.x509v3_context(Some(&ca), None))
            .unwrap();
        cert.append_extension(san).unwrap();
        cert.sign(&ca_key, MessageDigest::sha256()).unwrap();
        Self {
            server,
            cert: cert.build(),
            key,
            _dir: dir,
        }
    }

    async fn signed(&self, sender: &str, cn: &str, san: &str) -> Result<(), KipukaError> {
        self.post(ir(
            sender,
            Protection::Signed(&self.cert, &self.key),
            cn,
            san,
        ))
        .await
    }

    async fn mac(&self, cn: &str, san: &str) -> Result<(), KipukaError> {
        self.post(ir(MAC_REFERENCE, Protection::Mac, cn, san)).await
    }

    async fn post(&self, body: Vec<u8>) -> Result<(), KipukaError> {
        kipuka::routes::cmp::post_cmp(State(self.server.state.clone()), body.into())
            .await
            .map(drop)
    }

    async fn issued(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM certificates")
            .fetch_one(&self.server.state.db)
            .await
            .unwrap()
    }

    async fn actors(&self, event_type: &str) -> Vec<String> {
        sqlx::query_scalar("SELECT actor FROM audit_events WHERE event_type = ?")
            .bind(event_type)
            .fetch_all(&self.server.state.db)
            .await
            .unwrap()
    }
}

#[track_caller]
fn assert_forbidden(result: Result<(), KipukaError>) {
    match result {
        Err(KipukaError::Forbidden(_)) => {}
        other => panic!("expected Forbidden, got {other:?}"),
    }
}

/// The `sender` header is chosen by the client, so claiming another device's
/// name there must not authorize a certificate for it.
#[tokio::test]
async fn signed_request_is_bound_to_the_signer_certificate_not_the_sender() {
    let f = Fixture::new("require_cn_match = true", "").await;

    assert_forbidden(f.signed(DEVICE_B, DEVICE_B, DEVICE_B).await);
    assert_eq!(f.issued().await, 0);
    assert_eq!(f.actors("enroll.reject").await, [DEVICE_A]);
    assert_eq!(f.actors("enroll.request").await, [DEVICE_A]);

    f.signed(DEVICE_B, DEVICE_A, DEVICE_A).await.unwrap();
    assert_eq!(f.issued().await, 1);
}

#[tokio::test]
async fn san_match_binds_the_signer_to_the_requested_san() {
    let f = Fixture::new("require_san_match = true", "").await;
    assert_forbidden(f.signed(DEVICE_B, DEVICE_A, DEVICE_B).await);
    assert_eq!(f.issued().await, 0);
    f.signed(DEVICE_A, DEVICE_A, DEVICE_A).await.unwrap();
    assert_eq!(f.issued().await, 1);
}

/// A shared-secret holder is limited to the configured namespace.
#[tokio::test]
async fn mac_request_is_limited_to_permitted_names() {
    let f = Fixture::new(r#"permitted_dns_names = ["*.example.test"]"#, "").await;
    assert_forbidden(f.mac(DEVICE_A, "www.attacker.invalid").await);
    assert_eq!(f.issued().await, 0);
    assert_eq!(f.actors("enroll.reject").await, [MAC_REFERENCE]);
    f.mac(DEVICE_A, DEVICE_A).await.unwrap();
    assert_eq!(f.issued().await, 1);
}

/// The controls are opt-in, as they are on EST labels.
#[tokio::test]
async fn without_a_policy_any_name_is_issued() {
    let f = Fixture::new("", "").await;
    f.mac(DEVICE_B, "anything.invalid").await.unwrap();
    assert_eq!(f.issued().await, 1);
}
