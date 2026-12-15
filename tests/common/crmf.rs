//! Build CRMF certification requests (RFC 4211) for the enrollment tests.
//!
//! The CMC `crm` body part carries a bare `CertReqMsg`, so these helpers
//! build one with a real signature proof of possession: the signature is
//! over the DER of `CertRequest`, which is what RFC 4211 Appendix C
//! requires when `subject` and `publicKey` are both present in the
//! template and `poposkInput` is therefore absent.

#![allow(dead_code)]

use std::io::Write;
use std::process::Command;

use synta::Encode;

/// A CRMF request and the key that proves possession of it.
pub struct CrmfRequest {
    /// DER of the `CertReqMsg`.
    pub der: Vec<u8>,
    /// PEM of the subject's private key.
    pub key_pem: Vec<u8>,
    /// The `certReqId` carried in the request.
    pub cert_req_id: u32,
}

/// Build a signed `CertReqMsg` for `common_name`.
///
/// `cert_req_id` becomes the request's `certReqId`, which CMC uses as the
/// body-part id for a `crm` alternative.
pub fn signed_cert_req_msg(common_name: &str, cert_req_id: u32) -> CrmfRequest {
    build(common_name, cert_req_id, PopoMode::Signature)
}

/// Build a `CertReqMsg` whose proof of possession is `raVerified`.
///
/// kipuka must refuse this: an RA's assertion is not evidence that the
/// requester holds the private key.
pub fn ra_verified_cert_req_msg(common_name: &str, cert_req_id: u32) -> CrmfRequest {
    build(common_name, cert_req_id, PopoMode::RaVerified)
}

/// Build a `CertReqMsg` with a signature that does not match the request.
pub fn tampered_cert_req_msg(common_name: &str, cert_req_id: u32) -> CrmfRequest {
    build(common_name, cert_req_id, PopoMode::BadSignature)
}

enum PopoMode {
    Signature,
    RaVerified,
    BadSignature,
}

fn build(common_name: &str, cert_req_id: u32, popo_mode: PopoMode) -> CrmfRequest {
    use synta_certificate::crmf_types::{
        CertReqMsg, CertRequest, CertTemplate, POPOSigningKey, ProofOfPossession,
    };

    let dir = tempfile::tempdir().expect("temp dir");
    let key_path = dir.path().join("subject.key");
    let csr_path = dir.path().join("subject.csr");

    run(&[
        "openssl",
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        key_path.to_str().unwrap(),
    ]);
    // A throwaway CSR is the cheapest correct source of an encoded Name, an
    // SPKI and a matching AlgorithmIdentifier — all three come back exactly
    // as OpenSSL would put them on the wire.
    run(&[
        "openssl",
        "req",
        "-new",
        "-key",
        key_path.to_str().unwrap(),
        "-subj",
        &format!("/CN={common_name}"),
        "-outform",
        "DER",
        "-out",
        csr_path.to_str().unwrap(),
    ]);

    let key_pem = std::fs::read(&key_path).expect("read key");
    let csr_der = std::fs::read(&csr_path).expect("read csr");
    let csr = synta_certificate::csr::CertificationRequest::from_der(&csr_der).expect("parse csr");

    let subject_der = encode(&csr.certification_request_info.subject);
    let spki_der = encode(&csr.certification_request_info.subject_pkinfo);
    let algorithm_der = encode(&csr.signature_algorithm);

    let template = CertTemplate {
        version: None,
        serial_number: None,
        signing_alg: None,
        issuer: None,
        validity: None,
        subject: Some(synta_certificate::Name::from_der(&subject_der).expect("parse subject")),
        public_key: Some(
            synta_certificate::SubjectPublicKeyInfo::from_der(&spki_der).expect("parse spki"),
        ),
        issuer_uid: None,
        subject_uid: None,
        extensions: None,
    };

    let cert_req = CertRequest {
        cert_req_id: synta::Integer::from_i64(i64::from(cert_req_id)),
        cert_template: template,
        controls: None,
    };
    let cert_req_der = encode(&cert_req);

    // RFC 4211 Appendix C: with a complete CertTemplate the signature is
    // over the DER of CertRequest itself.
    let mut signature = sign(&key_path, &cert_req_der);
    if matches!(popo_mode, PopoMode::BadSignature) {
        let last = signature.last_mut().expect("non-empty signature");
        *last ^= 0xff;
    }

    let algorithm =
        synta_certificate::AlgorithmIdentifier::from_der(&algorithm_der).expect("parse sig alg");
    let popo = match popo_mode {
        PopoMode::RaVerified => ProofOfPossession::RaVerified(synta::Null),
        PopoMode::Signature | PopoMode::BadSignature => {
            ProofOfPossession::Signature(POPOSigningKey {
                poposk_input: None,
                algorithm_identifier: algorithm,
                signature: synta::BitStringRef::new(&signature, 0).expect("bit string"),
            })
        }
    };

    let message = CertReqMsg {
        cert_req,
        popo: Some(popo),
        reg_info: None,
    };

    CrmfRequest {
        der: encode(&message),
        key_pem,
        cert_req_id,
    }
}

fn encode<T: Encode>(value: &T) -> Vec<u8> {
    let mut encoder = synta::Encoder::new(synta::Encoding::Der);
    value.encode(&mut encoder).expect("encode");
    encoder.finish().expect("finish")
}

fn sign(key_path: &std::path::Path, message: &[u8]) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("temp dir");
    let message_path = dir.path().join("message.bin");
    let signature_path = dir.path().join("message.sig");
    std::fs::File::create(&message_path)
        .expect("create message")
        .write_all(message)
        .expect("write message");

    run(&[
        "openssl",
        "dgst",
        "-sha256",
        "-sign",
        key_path.to_str().unwrap(),
        "-out",
        signature_path.to_str().unwrap(),
        message_path.to_str().unwrap(),
    ]);

    std::fs::read(&signature_path).expect("read signature")
}

/// Wrap a `CertReqMsg` as the CMC `crm` alternative of `TaggedRequest`.
///
/// RFC 5272 Section 3.2.1 defines `crm [1] CertReqMsg`, and the CMC module
/// uses implicit tags, so the message's own SEQUENCE identifier becomes
/// `[1]`.  Note that `synta_cmc`'s `PKIDataBuilder::add_crmf_request`
/// instead wraps the CRMF in a `TaggedCertificationRequest`, which is not
/// this structure; these tests encode the RFC's shape directly so they do
/// not inherit that.
pub fn as_tagged_request(cert_req_msg_der: &[u8]) -> Vec<u8> {
    let mut out = cert_req_msg_der.to_vec();
    out[0] = 0xa1;
    out
}

fn run(args: &[&str]) {
    let output = Command::new(args[0])
        .args(&args[1..])
        .output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", args[0]));
    assert!(
        output.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
