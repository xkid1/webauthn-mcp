//! Tiny DER writer used only to mint X.509 test certificates (ECDSA P-256).

use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};

fn len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![u8::try_from(n).unwrap()];
    }
    let bytes: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|&b| b == 0)
        .collect();
    [vec![0x80 | u8::try_from(bytes.len()).unwrap()], bytes].concat()
}

pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    [vec![tag], len(body.len()), body].concat()
}

pub fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, parts)
}

fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, parts)
}

fn int(n: u64) -> Vec<u8> {
    let mut b: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|&x| x == 0)
        .collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(0x02, &[&b])
}

pub fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut out = vec![u8::try_from(arcs[0] * 40 + arcs[1]).unwrap()];
    for &arc in &arcs[2..] {
        let mut chunk = vec![u8::try_from(arc & 0x7f).unwrap()];
        let mut v = arc >> 7;
        while v > 0 {
            chunk.insert(0, u8::try_from(v & 0x7f).unwrap() | 0x80);
            v >>= 7;
        }
        out.extend(chunk);
    }
    tlv(0x06, &[&out])
}

fn utf8(s: &str) -> Vec<u8> {
    tlv(0x0c, &[s.as_bytes()])
}

fn bool_(v: bool) -> Vec<u8> {
    tlv(0x01, &[&[if v { 0xff } else { 0 }]])
}

fn octet(b: &[u8]) -> Vec<u8> {
    tlv(0x04, &[b])
}

fn bit_string(b: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0], b])
}

/// UTCTime from seconds since epoch (years 2000–2049).
fn utc_time(epoch_secs: i64) -> Vec<u8> {
    let days = epoch_secs.div_euclid(86_400);
    let secs = epoch_secs.rem_euclid(86_400);
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let s = format!(
        "{:02}{m:02}{d:02}{:02}{:02}{:02}Z",
        y % 100,
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    );
    tlv(0x17, &[s.as_bytes()])
}

fn name(attrs: &[(&str, &str)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = attrs
        .iter()
        .map(|(o, v)| set(&[&seq(&[&oid(o), &utf8(v)])]))
        .collect();
    seq(&rdns.iter().map(Vec::as_slice).collect::<Vec<_>>())
}

pub const ATTESTATION_SUBJECT: &[(&str, &str)] = &[
    ("2.5.4.6", "SG"),
    ("2.5.4.10", "Test Vendor"),
    ("2.5.4.11", "Authenticator Attestation"),
    ("2.5.4.3", "Test Attestation Leaf"),
];
pub const ROOT_SUBJECT: &[(&str, &str)] = &[
    ("2.5.4.6", "SG"),
    ("2.5.4.10", "Test Vendor"),
    ("2.5.4.3", "Test Root CA"),
];

pub struct TestCertificate {
    pub der: Vec<u8>,
    key: std::sync::Arc<EcdsaKeyPair>,
    subject: Vec<(String, String)>,
}

impl Clone for TestCertificate {
    fn clone(&self) -> Self {
        Self {
            der: self.der.clone(),
            key: self.key.clone(),
            subject: self.subject.clone(),
        }
    }
}

impl TestCertificate {
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.key
            .sign(&SystemRandom::new(), data)
            .unwrap()
            .as_ref()
            .to_vec()
    }
}

#[derive(Default)]
pub struct CertOptions<'a> {
    pub subject: &'a [(&'a str, &'a str)],
    pub issuer: Option<&'a TestCertificate>,
    pub ca: bool,
    pub aaguid: Option<[u8; 16]>,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub serial: u64,
}

pub fn make_certificate(o: &CertOptions<'_>) -> TestCertificate {
    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
    let spki = seq(&[
        &seq(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]),
        &bit_string(key.public_key().as_ref()),
    ]);
    let ca_body = if o.ca { seq(&[&bool_(true)]) } else { seq(&[]) };
    let mut exts = vec![seq(&[&oid("2.5.29.19"), &bool_(true), &octet(&ca_body)])];
    if let Some(a) = o.aaguid {
        exts.push(seq(&[&oid("1.3.6.1.4.1.45724.1.1.4"), &octet(&octet(&a))]));
    }
    let now = webauthn_mcp::utils::now_ms() / 1000;
    let issuer_subject: Vec<(String, String)> = o.issuer.map_or_else(
        || {
            o.subject
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect()
        },
        |i| i.subject.clone(),
    );
    let issuer_refs: Vec<(&str, &str)> = issuer_subject
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let ecdsa_sha256 = seq(&[&oid("1.2.840.10045.4.3.2")]);
    let tbs = seq(&[
        &tlv(0xa0, &[&int(2)]),
        &int(o.serial.max(1)),
        &ecdsa_sha256,
        &name(&issuer_refs),
        &seq(&[
            &utc_time(o.not_before.unwrap_or(now - 86_400)),
            &utc_time(o.not_after.unwrap_or(now + 365 * 86_400)),
        ]),
        &name(o.subject),
        &spki,
        &tlv(
            0xa3,
            &[&seq(&exts.iter().map(Vec::as_slice).collect::<Vec<_>>())],
        ),
    ]);
    let signer: &EcdsaKeyPair = o.issuer.map_or(&key, |i| i.key.as_ref());
    let sig = signer.sign(&rng, &tbs).unwrap();
    let der = seq(&[&tbs, &ecdsa_sha256, &bit_string(sig.as_ref())]);
    TestCertificate {
        der,
        key: std::sync::Arc::new(key),
        subject: o
            .subject
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect(),
    }
}
