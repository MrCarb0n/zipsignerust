// ZipSigner Rust - High-performance, memory-safe cryptographic signing and verification for Android ZIP archives
// Copyright (C) 2025 Tiash H Kabir / @MrCarb0n
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use crate::{error::SignerError, keys::KeyChain};
use simple_asn1::{from_der, ASN1Block, BigInt, BigUint, OID};
use x509_parser::prelude::*;

const MAX_ASN1_DEPTH: usize = 64;

fn check_asn1_depth(der: &[u8], max_depth: usize) -> Result<(), SignerError> {
    fn read_len(input: &[u8], i: &mut usize) -> Option<usize> {
        let b = *input.get(*i)?;
        *i += 1;
        if b & 0x80 == 0 {
            return Some(b as usize);
        }
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || *i + n > input.len() {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | input[*i] as usize;
            *i += 1;
        }
        Some(len)
    }
    fn walk(
        input: &[u8],
        mut i: usize,
        end: usize,
        depth: usize,
        max_depth: usize,
    ) -> Option<usize> {
        if depth > max_depth {
            return None;
        }
        while i < end {
            let tag = *input.get(i)?;
            i += 1;
            if tag & 0x1f == 0x1f || (tag & 0xc0 == 0 && matches!(tag, 0x10 | 0x11)) {
                return None;
            }
            let len = read_len(input, &mut i)?;
            let next = i.checked_add(len)?;
            if next > end || next > input.len() {
                return None;
            }
            let constructed = tag & 0x20 != 0;
            if constructed {
                i = walk(input, i, next, depth + 1, max_depth)?;
            } else {
                i = next;
            }
        }
        if i == end {
            Some(i)
        } else {
            None
        }
    }
    if walk(der, 0, der.len(), 0, max_depth).is_none() {
        return Err(SignerError::Validation(
            "Malformed or too deeply nested ASN.1 structure".into(),
        ));
    }
    Ok(())
}

fn encode_len(sz: usize) -> Vec<u8> {
    if sz < 128 {
        vec![sz as u8]
    } else {
        let mut parts = Vec::new();
        let mut n = sz;
        while n > 0 {
            parts.push((n & 0xFF) as u8);
            n >>= 8;
        }
        parts.reverse();
        let mut res = vec![0x80 | (parts.len() as u8)];
        res.extend(parts);
        res
    }
}

fn wrap_tag(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut res = vec![tag];
    res.extend(encode_len(content.len()));
    res.extend_from_slice(content);
    res
}

fn seq_items<'b>(block: &'b ASN1Block, what: &str) -> Result<&'b [ASN1Block], SignerError> {
    match block {
        ASN1Block::Sequence(_, v) | ASN1Block::Set(_, v) => Ok(v),
        _ => Err(SignerError::Validation(format!(
            "Expected SEQUENCE/SET for {}",
            what
        ))),
    }
}

/// messageDigest bytes from a single Attribute, if its OID matches.
fn attr_digest(attr: &ASN1Block, md_oid: &OID) -> Option<Vec<u8>> {
    match attr {
        ASN1Block::Sequence(_, items) => match items.as_slice() {
            [ASN1Block::ObjectIdentifier(_, o), ASN1Block::Set(_, vals)] if o == md_oid => {
                match vals.as_slice() {
                    [ASN1Block::OctetString(_, d)] => Some(d.clone()),
                    _ => None,
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// signingTime (OID 1.2.840.113549.1.9.5) Unix timestamp from one Attribute.
fn attr_time(attr: &ASN1Block, st_oid: &OID) -> Option<i64> {
    match attr {
        ASN1Block::Sequence(_, items) => match items.as_slice() {
            [ASN1Block::ObjectIdentifier(_, o), ASN1Block::Set(_, vals)] if o == st_oid => {
                match vals.as_slice() {
                    [ASN1Block::UTCTime(_, t)] | [ASN1Block::GeneralizedTime(_, t)] => {
                        Some(t.assume_utc().unix_timestamp())
                    }
                    _ => None,
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// The single signingTime in signed attributes, if exactly one is present.
fn signed_attrs_signing_time(bytes: &[u8]) -> Option<i64> {
    let attrs = from_der(bytes).ok()?;
    let st_oid = simple_asn1::oid!(1, 2, 840, 113549, 1, 9, 5);
    let mut times = attrs.iter().filter_map(|attr| attr_time(attr, &st_oid));
    match (times.next(), times.next()) {
        (Some(t), None) => Some(t),
        _ => None,
    }
}

fn signed_attrs_digest(bytes: &[u8]) -> Result<Vec<u8>, SignerError> {
    let attrs = from_der(bytes)
        .map_err(|e| SignerError::Validation(format!("Invalid signed attributes: {e}")))?;
    let md_oid = simple_asn1::oid!(1, 2, 840, 113549, 1, 9, 4);
    let mut matches = attrs.iter().filter(|attr| {
        matches!(attr, ASN1Block::Sequence(_, items)
            if matches!(items.first(), Some(ASN1Block::ObjectIdentifier(_, oid)) if oid == md_oid))
    });
    matches
        .next()
        .filter(|_| matches.next().is_none())
        .and_then(|attr| attr_digest(attr, &md_oid))
        .ok_or_else(|| {
            SignerError::Validation("Expected one messageDigest in signed attributes".into())
        })
}

/// Hash algorithm named in the PKCS7 SignerInfo. Drives both the RSA
/// signature check and the messageDigest comparison, so archives signed by
/// other tools (jarsigner defaults to SHA-384) verify here too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    fn from_oid(oid: &OID) -> Option<Self> {
        let sha1 = simple_asn1::oid!(1, 3, 14, 3, 2, 26);
        let sha256 = simple_asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 1);
        let sha384 = simple_asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2);
        let sha512 = simple_asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 3);
        if oid == sha1 {
            Some(Self::Sha1)
        } else if oid == sha256 {
            Some(Self::Sha256)
        } else if oid == sha384 {
            Some(Self::Sha384)
        } else if oid == sha512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    pub fn digest(self) -> &'static ring::digest::Algorithm {
        match self {
            Self::Sha1 => &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &ring::digest::SHA256,
            Self::Sha384 => &ring::digest::SHA384,
            Self::Sha512 => &ring::digest::SHA512,
        }
    }

    pub fn verification_algorithm(self) -> &'static dyn ring::signature::VerificationAlgorithm {
        match self {
            Self::Sha1 => &ring::signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            Self::Sha384 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
            Self::Sha512 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
        }
    }
}

/// PKCS7 signer info extracted from a signature blob.
pub struct SignerInfo {
    pub signature: Vec<u8>,
    pub signed_data: Vec<u8>,
    pub message_digest: Option<Vec<u8>>,
    pub signing_time_unix: Option<i64>,
    pub digest_algorithm: DigestAlgorithm,
    pub signer_cert_der: Vec<u8>,
}

/// Extract PKCS7 signer info: signature bytes, data covered by signature, and optional messageDigest.
pub fn extract_signer_info(pkcs7_der: &[u8]) -> Result<SignerInfo, SignerError> {
    check_asn1_depth(pkcs7_der, MAX_ASN1_DEPTH)?;
    let asn1_err = |e| SignerError::Validation(format!("PKCS7 parse error: {}", e));
    let top = from_der(pkcs7_der).map_err(asn1_err)?;
    let ci = seq_items(
        top.first()
            .ok_or_else(|| SignerError::Validation("Empty PKCS7".into()))?,
        "ContentInfo",
    )?;
    // ContentInfo = SEQUENCE { OID, [0] EXPLICIT SignedData }.
    let sd_seq = match ci.iter().find(|b| matches!(b, ASN1Block::Explicit(..))) {
        Some(ASN1Block::Explicit(_, _, _, inner)) => seq_items(inner.as_ref(), "SignedData")?,
        _ => return Err(SignerError::Validation("SignedData not found".into())),
    };

    // SignedData holds digestAlgorithms SET and signerInfos SET.
    let si_items = sd_seq
        .iter()
        .filter_map(|b| match b {
            ASN1Block::Set(_, v) => Some(v.as_slice()),
            _ => None,
        })
        .next_back()
        .ok_or_else(|| SignerError::Validation("SignerInfos not found".into()))?;
    let [signer] = si_items else {
        return Err(SignerError::Validation("Expected one PKCS7 signer".into()));
    };
    let si = seq_items(signer, "SignerInfo")?;
    let invalid_signer =
        || SignerError::Validation("Missing or ambiguous PKCS7 signer certificate".into());
    let [issuer, ASN1Block::Integer(_, serial)] = seq_items(
        si.get(1).ok_or_else(invalid_signer)?,
        "IssuerAndSerialNumber",
    )?
    else {
        return Err(invalid_signer());
    };
    let issuer = der_block(pkcs7_der, issuer.offset()).ok_or_else(invalid_signer)?;
    let cert_slot = sd_seq.get(3).ok_or_else(invalid_signer)?.offset();
    let mut certs = der_content(pkcs7_der, cert_slot, 0xa0).ok_or_else(invalid_signer)?;
    let mut signer_cert_der = None;
    while !certs.is_empty() {
        let (rest, cert) = X509Certificate::from_der(certs).map_err(|_| invalid_signer())?;
        let magnitude = cert.tbs_certificate.serial.to_bytes_be();
        // v1 encoded the unsigned magnitude as a signed integer without its leading zero.
        if cert.issuer().as_raw() == issuer
            && (*serial == BigInt::from(cert.tbs_certificate.serial.clone())
                || *serial == BigInt::from_signed_bytes_be(&magnitude))
            && signer_cert_der.replace(cert.as_raw().to_vec()).is_some()
        {
            return Err(invalid_signer());
        }
        certs = rest;
    }
    let signer_cert_der = signer_cert_der.ok_or_else(invalid_signer)?;
    let digest_algorithm = si
        .get(2)
        .and_then(|b| match b {
            ASN1Block::Sequence(_, items) => items.iter().find_map(|x| match x {
                ASN1Block::ObjectIdentifier(_, o) => DigestAlgorithm::from_oid(o),
                _ => None,
            }),
            _ => None,
        })
        .ok_or_else(|| {
            SignerError::Validation("Unsupported or missing PKCS7 digest algorithm".into())
        })?;
    // Authenticated attributes are optional for interop; if present verify over them.
    let (signed_data, message_digest, signing_time_unix) = if let Some(bytes) = si
        .get(3)
        .and_then(|slot| der_content(pkcs7_der, slot.offset(), 0xa0))
    {
        (
            wrap_tag(0x31, bytes),
            Some(signed_attrs_digest(bytes)?),
            signed_attrs_signing_time(bytes),
        )
    } else {
        (Vec::new(), None, None)
    };
    let signature_index = if message_digest.is_some() { 5 } else { 4 };
    let (Some(ASN1Block::Sequence(..)), Some(ASN1Block::OctetString(_, signature))) =
        (si.get(signature_index - 1), si.get(signature_index))
    else {
        return Err(SignerError::Validation("Signature not found".into()));
    };
    Ok(SignerInfo {
        signature: signature.clone(),
        signed_data,
        message_digest,
        signing_time_unix,
        digest_algorithm,
        signer_cert_der,
    })
}

fn read_der_len(input: &[u8]) -> Option<(usize, usize)> {
    let b = *input.first()?;
    if b & 0x80 == 0 {
        return Some((b as usize, 1));
    }
    let n = (b & 0x7f) as usize;
    if n == 0 || n > 4 || 1 + n > input.len() {
        return None;
    }
    let mut len = 0usize;
    for j in 0..n {
        len = (len << 8) | input[1 + j] as usize;
    }
    Some((len, 1 + n))
}

fn der_block(der: &[u8], offset: usize) -> Option<&[u8]> {
    let input = der.get(offset..)?;
    let (len, header) = read_der_len(input.get(1..)?)?;
    input.get(..len.checked_add(header + 1)?)
}

fn der_content(der: &[u8], offset: usize, tag: u8) -> Option<&[u8]> {
    let block = der_block(der, offset)?;
    let (_, header) = read_der_len(&block[1..])?;
    (block[0] == tag).then_some(&block[header + 1..])
}

pub fn gen_rsa(keys: &KeyChain, sf: &[u8]) -> Result<Vec<u8>, SignerError> {
    use ring::{digest, signature};

    let key_pair = keys
        .private_key
        .as_ref()
        .ok_or_else(|| SignerError::Config("Private key missing for signing".into()))?;

    let cert_der = keys
        .cert_der
        .as_ref()
        .ok_or_else(|| SignerError::Config("Certificate missing for signing".into()))?;

    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| SignerError::Config(format!("Failed to parse cert for PKCS7: {}", e)))?;

    let issuer_der = cert.tbs_certificate.issuer.as_raw();
    let serial_bytes = cert.tbs_certificate.serial.to_bytes_be();
    // X.509 serials are unsigned; signed parsing encodes high-bit serials negative.
    let serial_bigint = BigInt::from(BigUint::from_bytes_be(&serial_bytes));

    let oid_data = simple_asn1::oid!(1, 2, 840, 113549, 1, 7, 1);
    let oid_signed_data = simple_asn1::oid!(1, 2, 840, 113549, 1, 7, 2);
    let oid_sha256 = simple_asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 1);
    let oid_rsa = simple_asn1::oid!(1, 2, 840, 113549, 1, 1, 1);
    let oid_content_type = simple_asn1::oid!(1, 2, 840, 113549, 1, 9, 3);
    let oid_message_digest = simple_asn1::oid!(1, 2, 840, 113549, 1, 9, 4);

    let attr_ct = ASN1Block::Sequence(
        0,
        vec![
            ASN1Block::ObjectIdentifier(0, oid_content_type),
            ASN1Block::Set(0, vec![ASN1Block::ObjectIdentifier(0, oid_data.clone())]),
        ],
    );

    let digest_sha256 = digest::digest(&digest::SHA256, sf);
    let digest_bytes = digest_sha256.as_ref().to_vec();

    let attr_md = ASN1Block::Sequence(
        0,
        vec![
            ASN1Block::ObjectIdentifier(0, oid_message_digest),
            ASN1Block::Set(0, vec![ASN1Block::OctetString(0, digest_bytes)]),
        ],
    );

    // signingTime=now so verifiers can evaluate cert validity at signing
    // time. This makes signatures differ between runs (entry timestamps
    // stay reproducible). Built via parsed DER since simple_asn1's time
    // types are not re-exported.
    let oid_signing_time = simple_asn1::oid!(1, 2, 840, 113549, 1, 9, 5);
    let now = ASN1Time::now().to_datetime();
    let utc_text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        now.year().rem_euclid(100),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let mut utc_der = vec![0x17, utc_text.len() as u8];
    utc_der.extend_from_slice(utc_text.as_bytes());
    let utc_block = from_der(&utc_der)
        .ok()
        .and_then(|mut blocks| blocks.pop())
        .ok_or_else(|| SignerError::Config("Failed to build signingTime".into()))?;
    let attr_st = ASN1Block::Sequence(
        0,
        vec![
            ASN1Block::ObjectIdentifier(0, oid_signing_time),
            ASN1Block::Set(0, vec![utc_block]),
        ],
    );

    // DER SET OF must be sorted by encoding; simple_asn1 does not sort.
    let mut attr_ders = [attr_ct, attr_md, attr_st]
        .iter()
        .map(simple_asn1::to_der)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SignerError::Config(format!("ASN1 encode error: {e}")))?;
    attr_ders.sort();
    let auth_attrs_der = wrap_tag(0x31, &attr_ders.concat());

    let mut auth_attrs_implicit = auth_attrs_der.clone();
    if auth_attrs_implicit.is_empty() || auth_attrs_implicit[0] != 0x31 {
        return Err(SignerError::Config(
            "Failed to generate attributes SET".into(),
        ));
    }
    auth_attrs_implicit[0] = 0xA0;

    let mut signature_bytes = vec![0u8; key_pair.public().modulus_len()];
    let rng = ring::rand::SystemRandom::new();
    key_pair.sign(
        &signature::RSA_PKCS1_SHA256,
        &rng,
        &auth_attrs_der,
        &mut signature_bytes,
    )?;

    let si_ver = simple_asn1::to_der(&ASN1Block::Integer(0, BigInt::from(1)))
        .map_err(|e| SignerError::Config(format!("ASN1 encoding error for version: {}", e)))?;
    let issuer_blocks = simple_asn1::from_der(issuer_der)
        .map_err(|e| SignerError::Config(format!("Issuer parse error: {}", e)))?;
    let iasn = ASN1Block::Sequence(
        0,
        vec![
            issuer_blocks.into_iter().next().ok_or_else(|| {
                SignerError::Config("No issuer block found in certificate".to_string())
            })?,
            ASN1Block::Integer(0, serial_bigint),
        ],
    );
    let si_iasn = simple_asn1::to_der(&iasn)
        .map_err(|e| SignerError::Config(format!("ASN1 encoding error for issuer: {}", e)))?;
    let si_da = simple_asn1::to_der(&ASN1Block::Sequence(
        0,
        vec![
            ASN1Block::ObjectIdentifier(0, oid_sha256.clone()),
            ASN1Block::Null(0),
        ],
    ))
    .map_err(|e| SignerError::Config(format!("ASN1 encoding error for digest algorithm: {}", e)))?;
    let si_ea = simple_asn1::to_der(&ASN1Block::Sequence(
        0,
        vec![ASN1Block::ObjectIdentifier(0, oid_rsa), ASN1Block::Null(0)],
    ))
    .map_err(|e| {
        SignerError::Config(format!(
            "ASN1 encoding error for encryption algorithm: {}",
            e
        ))
    })?;
    let si_ed = simple_asn1::to_der(&ASN1Block::OctetString(0, signature_bytes))
        .map_err(|e| SignerError::Config(format!("ASN1 encoding error for signature: {}", e)))?;

    let mut si_content = Vec::new();
    si_content.extend(si_ver);
    si_content.extend(si_iasn);
    si_content.extend(si_da);
    si_content.extend(auth_attrs_implicit);
    si_content.extend(si_ea);
    si_content.extend(si_ed);
    let signer_info = wrap_tag(0x30, &si_content);

    let sd_ver = simple_asn1::to_der(&ASN1Block::Integer(0, BigInt::from(1))).map_err(|e| {
        SignerError::Config(format!(
            "ASN1 encoding error for signed data version: {}",
            e
        ))
    })?;
    let da_set = ASN1Block::Set(
        0,
        vec![ASN1Block::Sequence(
            0,
            vec![
                ASN1Block::ObjectIdentifier(0, oid_sha256),
                ASN1Block::Null(0),
            ],
        )],
    );
    let sd_da = simple_asn1::to_der(&da_set).map_err(|e| {
        SignerError::Config(format!(
            "ASN1 encoding error for digest algorithm set: {}",
            e
        ))
    })?;
    let eci = ASN1Block::Sequence(0, vec![ASN1Block::ObjectIdentifier(0, oid_data)]);
    let sd_eci = simple_asn1::to_der(&eci)
        .map_err(|e| SignerError::Config(format!("ASN1 encoding error for content info: {}", e)))?;
    let sd_certs = wrap_tag(0xA0, cert_der);
    let sd_si = wrap_tag(0x31, &signer_info);

    let mut sd_content = Vec::new();
    sd_content.extend(sd_ver);
    sd_content.extend(sd_da);
    sd_content.extend(sd_eci);
    sd_content.extend(sd_certs);
    sd_content.extend(sd_si);
    let signed_data = wrap_tag(0x30, &sd_content);

    let ci_oid =
        simple_asn1::to_der(&ASN1Block::ObjectIdentifier(0, oid_signed_data)).map_err(|e| {
            SignerError::Config(format!("ASN1 encoding error for content identifier: {}", e))
        })?;
    let ci_content = wrap_tag(0xA0, &signed_data);

    let mut ci_final = Vec::new();
    ci_final.extend(ci_oid);
    ci_final.extend(ci_content);

    Ok(wrap_tag(0x30, &ci_final))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_attrs_require_message_digest() {
        let content_type = ASN1Block::Sequence(
            0,
            vec![
                ASN1Block::ObjectIdentifier(0, simple_asn1::oid!(1, 2, 840, 113549, 1, 9, 3)),
                ASN1Block::Set(
                    0,
                    vec![ASN1Block::ObjectIdentifier(
                        0,
                        simple_asn1::oid!(1, 2, 840, 113549, 1, 7, 1),
                    )],
                ),
            ],
        );
        let attrs = simple_asn1::to_der(&content_type).unwrap();
        assert!(signed_attrs_digest(&attrs)
            .unwrap_err()
            .to_string()
            .contains("messageDigest"));
    }

    #[test]
    fn test_signer_serial_positive_and_matches_cert() {
        let keys = KeyChain::new(None, None, &crate::ui::Ui::silent()).unwrap();
        let der = gen_rsa(&keys, b"signature-file-bytes").unwrap();

        let top = from_der(&der).unwrap();
        let ci = seq_items(top.first().unwrap(), "ContentInfo").unwrap();
        let signed_data = ci
            .iter()
            .find_map(|b| match b {
                ASN1Block::Explicit(_, _, _, inner) => seq_items(inner.as_ref(), "SignedData").ok(),
                _ => None,
            })
            .unwrap();
        let signer_infos = signed_data
            .iter()
            .filter_map(|b| match b {
                ASN1Block::Set(_, v) => Some(v.as_slice()),
                _ => None,
            })
            .next_back()
            .unwrap();
        let si = seq_items(signer_infos.first().unwrap(), "SignerInfo").unwrap();
        let sid = seq_items(&si[1], "IssuerAndSerialNumber").unwrap();
        let ASN1Block::Integer(_, serial) = &sid[1] else {
            panic!("SignerInfo serial is not an INTEGER");
        };

        // X.509 serials are unsigned: a negative encoding breaks JDK/Android verifiers.
        assert!(*serial > BigInt::from(0), "serial encoded as {}", serial);

        let cert = X509Certificate::from_der(keys.cert_der.as_deref().unwrap())
            .unwrap()
            .1;
        let expected = BigInt::from(BigUint::from_bytes_be(
            &cert.tbs_certificate.serial.to_bytes_be(),
        ));
        assert_eq!(*serial, expected);
    }

    #[test]
    fn test_digest_algorithm_oid_mapping() {
        let sha1 = simple_asn1::oid!(1, 3, 14, 3, 2, 26);
        let sha256 = simple_asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 1);
        let sha384 = simple_asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2);
        let sha512 = simple_asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 3);
        let md5 = simple_asn1::oid!(1, 2, 840, 113549, 2, 5);
        assert_eq!(
            DigestAlgorithm::from_oid(&sha1),
            Some(DigestAlgorithm::Sha1)
        );
        assert_eq!(
            DigestAlgorithm::from_oid(&sha256),
            Some(DigestAlgorithm::Sha256)
        );
        assert_eq!(
            DigestAlgorithm::from_oid(&sha384),
            Some(DigestAlgorithm::Sha384)
        );
        assert_eq!(
            DigestAlgorithm::from_oid(&sha512),
            Some(DigestAlgorithm::Sha512)
        );
        assert_eq!(DigestAlgorithm::from_oid(&md5), None);
    }

    #[test]
    fn test_extract_signer_info_reads_digest_algorithm() {
        let keys = KeyChain::new(None, None, &crate::ui::Ui::silent()).unwrap();
        let der = gen_rsa(&keys, b"signature-file-bytes").unwrap();
        assert_eq!(
            extract_signer_info(&der).unwrap().digest_algorithm,
            DigestAlgorithm::Sha256
        );

        // Swap the SHA-256 digest OID for SHA-384/SHA-512 in both places it
        // appears (same DER length), as jarsigner's default output does.
        let sha256_oid = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ];
        for (last, expected) in [
            (0x02u8, DigestAlgorithm::Sha384),
            (0x03, DigestAlgorithm::Sha512),
        ] {
            let mut rewritten = der.clone();
            let mut target = sha256_oid;
            target[10] = last;
            let mut hits = 0;
            let mut i = 0;
            while i + sha256_oid.len() <= rewritten.len() {
                if rewritten[i..i + sha256_oid.len()] == sha256_oid {
                    rewritten[i..i + sha256_oid.len()].copy_from_slice(&target);
                    hits += 1;
                    i += sha256_oid.len();
                } else {
                    i += 1;
                }
            }
            assert_eq!(hits, 2, "digestAlgorithm + digestAlgorithms OID spots");
            assert_eq!(
                extract_signer_info(&rewritten).unwrap().digest_algorithm,
                expected
            );
        }
    }

    #[test]
    fn signing_time_parses_single_utc_time() {
        // Our own signatures carry signingTime=now.
        let keys = KeyChain::new(None, None, &crate::ui::Ui::silent()).unwrap();
        let der = gen_rsa(&keys, b"signature-file-bytes").unwrap();
        let t = extract_signer_info(&der)
            .unwrap()
            .signing_time_unix
            .expect("signingTime present");
        assert!((ASN1Time::now().timestamp() - t).abs() < 5);

        let utc = from_der(b"\x17\x0d260101000000Z")
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let attr = ASN1Block::Sequence(
            0,
            vec![
                ASN1Block::ObjectIdentifier(0, simple_asn1::oid!(1, 2, 840, 113549, 1, 9, 5)),
                ASN1Block::Set(0, vec![utc]),
            ],
        );
        let encoded = simple_asn1::to_der(&attr).unwrap();
        assert_eq!(signed_attrs_signing_time(&encoded), Some(1_767_225_600));
    }
}
