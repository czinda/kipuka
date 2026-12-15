//! CMP general message (`genm`) information types — RFC 4210 §5.3.19, RFC 9480.
//!
//! `process_general_message` used to return an empty `GenRepContent` for every
//! request, whatever was asked (#15). That is syntactically valid but
//! indistinguishable from a server that supports nothing, so a client could
//! not tell "not supported" from "not understood".
//!
//! These tests drive the real route and decode the `genp` body, so they check
//! what a client would actually receive.

#[allow(dead_code)]
mod common;

use axum::extract::State;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{X509, X509NameBuilder, extension::KeyUsage},
};
use synta::{Integer, OctetStringRef, RawDer};
use synta_certificate::cmp_types::{InfoTypeAndValue, PKIBody, PKIHeader, PKIMessage};

/// `id-it` info types, transcribed independently of `src/routes/cmp.rs` so the
/// test does not inherit a mistake from the code it is checking.
const ID_IT_UNSUPPORTED_OIDS: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 4, 7];
const ID_IT_CA_CERTS: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 4, 17];
const ID_IT_CERT_REQ_TEMPLATE: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 4, 19];

fn sequence(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    if bytes.len() < 128 {
        out.push(bytes.len() as u8);
    } else if bytes.len() < 256 {
        out.extend([0x81, bytes.len() as u8]);
    } else {
        out.extend([0x82, (bytes.len() >> 8) as u8, bytes.len() as u8]);
    }
    out.extend(bytes);
    out
}

/// A client certificate signed by the harness CA, usable for CMP signature
/// protection.
fn client(server: &common::TestServer) -> (X509, PKey<Private>) {
    let ca = X509::from_der(&server.ca.cert_der).unwrap();
    let ca_key = PKey::private_key_from_pem(&server.ca.key_pem).unwrap();
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "genm-client").unwrap();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(&name.build()).unwrap();
    cert.set_issuer_name(ca.subject_name()).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::from_unix(1).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    let mut usage = KeyUsage::new();
    usage.digital_signature();
    cert.append_extension(usage.build().unwrap()).unwrap();
    cert.sign(&ca_key, MessageDigest::sha256()).unwrap();
    (cert.build(), key)
}

/// A signature-protected `genm` whose `GenMsgContent` requests `oids`.
///
/// An empty slice produces the empty `SEQUENCE` that means "everything you
/// support" (RFC 4210 §5.3.19).
fn genm_request(cert: &X509, key: &PKey<Private>, oids: &[&[u32]]) -> Vec<u8> {
    let items: Vec<InfoTypeAndValue<'_>> = oids
        .iter()
        .map(|o| InfoTypeAndValue {
            info_type: synta::ObjectIdentifier::new(o).expect("test OID"),
            info_value: None,
        })
        .collect();
    let mut encoder = synta::Encoder::new(synta::Encoding::Der);
    synta::Encode::encode(&items, &mut encoder).expect("encode GenMsgContent");
    let body = encoder.finish().expect("finish GenMsgContent");

    let cert_der = cert.to_der().unwrap();
    let alg = synta_certificate::AlgorithmIdentifier::from_der(&[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 0x0b, 5, 0,
    ])
    .unwrap();
    let sender = synta_certificate::GeneralNameSpec::rfc822("synthetic@example.test");
    let recipient = synta_certificate::GeneralNameSpec::rfc822("ca@example.test");
    let mut msg = PKIMessage {
        header: PKIHeader {
            pvno: Integer::from_i64(2),
            sender: sender.to_general_name().unwrap(),
            recipient: recipient.to_general_name().unwrap(),
            message_time: None,
            protection_alg: Some(alg),
            sender_kid: None,
            recip_kid: None,
            transaction_id: Some(OctetStringRef::new(b"genm-transaction")),
            sender_nonce: Some(OctetStringRef::new(b"genm-nonce")),
            recip_nonce: None,
            free_text: None,
            general_info: None,
        },
        body: PKIBody::Genm(RawDer(&body)),
        protection: None,
        extra_certs: Some(vec![RawDer(&cert_der)]),
    };
    let joined = [msg.header.to_der().unwrap(), msg.body.to_der().unwrap()].concat();
    let signature = openssl::sign::Signer::new(MessageDigest::sha256(), key)
        .unwrap()
        .sign_oneshot_to_vec(&sequence(&joined))
        .unwrap();
    msg.protection = Some(synta::BitStringRef::new(&signature, 0).unwrap());
    msg.to_der().unwrap()
}

async fn server() -> (common::TestServer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let config = toml::from_str(&format!(
        r#"
[database]
url="sqlite::memory:"
[ca]
key_file="{}"
cert_file="/dev/null"
[cmp]
enabled=true
[ocsp]
enabled=false
[est]
disconnected=true
"#,
        dir.path().join("ca.pem").display()
    ))
    .unwrap();
    let server = common::TestServer::start_with_config(config).await;
    std::fs::write(dir.path().join("ca.pem"), &server.ca.key_pem).unwrap();
    (server, dir)
}

/// Post a `genm` and return the decoded `GenRepContent` entries as
/// (dotted OID, value bytes).
async fn genp_entries(
    server: &common::TestServer,
    request: Vec<u8>,
) -> Vec<(String, Option<Vec<u8>>)> {
    let response = kipuka::routes::cmp::post_cmp(State(server.state.clone()), request.into())
        .await
        .expect("genm must be accepted");
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("response body");

    let msg = PKIMessage::from_der(&bytes).expect("response must be a PKIMessage");
    let genp = match msg.body {
        PKIBody::Genp(raw) => raw.as_bytes().to_vec(),
        other => panic!("expected a genp body, got {other:?}"),
    };
    let items: Vec<InfoTypeAndValue<'_>> = synta::Decoder::new(&genp, synta::Encoding::Der)
        .decode()
        .expect("GenRepContent must decode as SEQUENCE OF InfoTypeAndValue");
    items
        .iter()
        .map(|i| {
            (
                i.info_type.to_string(),
                i.info_value.map(|v| v.as_bytes().to_vec()),
            )
        })
        .collect()
}

/// An empty `GenMsgContent` asks for everything the server supports, and must
/// be answered with every supported type, each carrying a value.
#[tokio::test]
async fn empty_genm_returns_every_supported_info_type() {
    let (server, _dir) = server().await;
    let (cert, key) = client(&server);

    let entries = genp_entries(&server, genm_request(&cert, &key, &[])).await;

    let types: Vec<&str> = entries.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        types,
        vec!["1.3.6.1.5.5.7.4.17", "1.3.6.1.5.5.7.4.19"],
        "an empty genm must be answered with caCerts and certReqTemplate"
    );
    assert!(
        entries.iter().all(|(_, v)| v.is_some()),
        "every answered info type must carry a value, got {entries:?}"
    );
}

/// `id-it-caCerts` returns the CA chain, byte-identical.
///
/// A certificate decoded and re-encoded can come back with a different
/// encoding, which would invalidate the signature over it, so the bytes must
/// pass through verbatim.
#[tokio::test]
async fn ca_certs_returns_the_chain_verbatim() {
    let (server, _dir) = server().await;
    let (cert, key) = client(&server);

    let entries = genp_entries(&server, genm_request(&cert, &key, &[ID_IT_CA_CERTS])).await;
    assert_eq!(
        entries.len(),
        1,
        "only caCerts was asked for, got {entries:?}"
    );
    assert_eq!(entries[0].0, "1.3.6.1.5.5.7.4.17");

    let value = entries[0].1.as_ref().expect("caCerts must carry a value");
    let members: Vec<RawDer<'_>> = synta::Decoder::new(value, synta::Encoding::Der)
        .decode()
        .expect("caCerts value must be a SEQUENCE OF CMPCertificate");
    assert_eq!(
        members.len(),
        1,
        "the harness configures one CA certificate and no intermediates"
    );
    assert_eq!(
        members[0].as_bytes(),
        server.ca.cert_der.as_slice(),
        "the CA certificate must be returned byte-for-byte"
    );
}

/// `id-it-certReqTemplate` returns a template naming the issuing CA, and —
/// per RFC 9480 §2.4 — carrying no public key.
#[tokio::test]
async fn cert_req_template_names_the_issuer_and_omits_the_public_key() {
    let (server, _dir) = server().await;
    let (cert, key) = client(&server);

    let entries = genp_entries(
        &server,
        genm_request(&cert, &key, &[ID_IT_CERT_REQ_TEMPLATE]),
    )
    .await;
    assert_eq!(entries.len(), 1, "only certReqTemplate was asked for");
    assert_eq!(entries[0].0, "1.3.6.1.5.5.7.4.19");

    let value = entries[0].1.as_ref().expect("template must carry a value");
    // CertReqTemplateValue ::= SEQUENCE { certTemplate CertTemplate, keySpec
    // Attributes OPTIONAL }; keySpec is omitted, so one member.
    let members: Vec<RawDer<'_>> = synta::Decoder::new(value, synta::Encoding::Der)
        .decode()
        .expect("certReqTemplate value must be a SEQUENCE");
    assert_eq!(
        members.len(),
        1,
        "keySpec is omitted, so the value holds the template alone"
    );

    let template = synta_certificate::crmf_types::CertTemplate::from_der(members[0].as_bytes())
        .expect("the member must be a CertTemplate");
    assert!(
        template.public_key.is_none(),
        "RFC 9480 §2.4 forbids publicKey in a certReqTemplate"
    );
    assert!(
        template.serial_number.is_none() && template.signing_alg.is_none(),
        "RFC 9480 §2.4 requires serialNumber and signingAlg to be omitted"
    );

    let issuer = template.issuer.expect("the template must name an issuer");
    let issuer_der = issuer.to_der().expect("issuer re-encodes");
    let ca = synta_certificate::Certificate::from_der(&server.ca.cert_der).unwrap();
    assert_eq!(
        synta_certificate::format_dn(&issuer_der),
        synta_certificate::format_dn(ca.tbs_certificate.subject.as_bytes()),
        "the template's issuer must be the CA that will sign"
    );
}

/// An info type the server does not implement comes back named in an
/// `id-it-unsupportedOIDs` entry, rather than being silently dropped.
#[tokio::test]
async fn unsupported_info_types_are_reported_not_dropped() {
    let (server, _dir) = server().await;
    let (cert, key) = client(&server);

    // id-it-currentCRL (.6) and id-it-rootCaKeyUpdate (.18): both real info
    // types this server does not answer.
    const CURRENT_CRL: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 4, 6];
    const ROOT_CA_KEY_UPDATE: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 4, 18];

    let entries = genp_entries(
        &server,
        genm_request(
            &cert,
            &key,
            &[CURRENT_CRL, ID_IT_CA_CERTS, ROOT_CA_KEY_UPDATE],
        ),
    )
    .await;

    let types: Vec<&str> = entries.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        types,
        vec!["1.3.6.1.5.5.7.4.17", "1.3.6.1.5.5.7.4.7"],
        "the supported type is answered and the rest collected into one \
         unsupportedOIDs entry, got {entries:?}"
    );

    let value = entries[1]
        .1
        .as_ref()
        .expect("unsupportedOIDs must carry a value");
    let oids: Vec<synta::ObjectIdentifier> = synta::Decoder::new(value, synta::Encoding::Der)
        .decode()
        .expect("unsupportedOIDs value must be a SEQUENCE OF OBJECT IDENTIFIER");
    let listed: Vec<String> = oids.iter().map(ToString::to_string).collect();
    assert_eq!(
        listed,
        vec!["1.3.6.1.5.5.7.4.6", "1.3.6.1.5.5.7.4.18"],
        "both unsupported types must be named, in request order"
    );
    assert_eq!(
        entries[1].0,
        synta::ObjectIdentifier::new(ID_IT_UNSUPPORTED_OIDS)
            .expect("test OID")
            .to_string(),
        "the report itself is id-it-unsupportedOIDs"
    );
}
