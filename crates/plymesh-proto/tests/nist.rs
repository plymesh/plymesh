//! Checks the post-quantum algorithms, as used by this crate, against vectors
//! published by NIST.

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, PqdsaVerifier, UnparsedPublicKey,
};

const VECTORS: &str = include_str!("data/nist.txt");

fn unhex(s: &str) -> Vec<u8> {
    let s = if s == "-" { "" } else { s };
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Whether each case must succeed, and its fields.
fn cases(name: &str) -> Vec<(bool, Vec<Vec<u8>>)> {
    let lines = VECTORS.lines().filter_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
    let parse = |l: &str| {
        let (expected, fields) = l.split_once(' ').unwrap();
        (expected == "accept", fields.split(' ').map(unhex).collect())
    };
    let cases: Vec<_> = lines.map(parse).collect();
    assert!(cases.len() >= 2, "{name}");
    cases
}

#[test]
fn ml_dsa_key_generation() {
    for (_, f) in cases("mldsa-keygen") {
        let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &f[0]).unwrap();
        assert_eq!(key.public_key().as_ref(), f[1]);
    }
}

#[test]
fn ml_dsa_verification() {
    for (n, (valid, f)) in cases("mldsa-verify").into_iter().enumerate() {
        let key = UnparsedPublicKey::new(&ML_DSA_65, &f[0]).parse().unwrap();
        let key = PqdsaVerifier::new(&key).unwrap();
        let result = key.verify_with_context(&f[1], &f[2], &f[3]);
        assert_eq!(result.is_ok(), valid, "case {n}");
    }
}

#[test]
fn ml_kem_decapsulation() {
    // Decapsulating a modified ciphertext succeeds, with an unrelated secret.
    for (_, f) in cases("mlkem-decap") {
        let key = DecapsulationKey::new(&ML_KEM_768, &f[0]).unwrap();
        let secret = key.decapsulate(Ciphertext::from(&f[1][..])).unwrap();
        assert_eq!(secret.as_ref(), f[2]);
    }
}

#[test]
fn ml_kem_public_key_check() {
    for (valid, f) in cases("mlkem-ek") {
        // The library checks a key when it is first used.
        let key = EncapsulationKey::new(&ML_KEM_768, &f[0]);
        assert_eq!(key.is_ok_and(|k| k.encapsulate().is_ok()), valid);
    }
}
