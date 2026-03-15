//! Tests using a simple TestCap to validate the generic token machinery.

use std::time::Duration;

use iroh::SecretKey;
use serde::Deserialize;
use serde::Serialize;

use crate::Cap;
use crate::TokenBuilder;
use crate::TokenVerifier;
use crate::error::AuthError;
use crate::token::Audience;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
enum TestCap {
    Read,
    Write,
    Admin,
    Delegate,
}

#[derive(Debug)]
enum TestOp {
    Read,
    Write,
}

impl Cap for TestCap {
    type Operation = TestOp;

    fn authorizes(&self, op: &TestOp) -> bool {
        match (self, op) {
            (TestCap::Read, TestOp::Read) => true,
            (TestCap::Write, TestOp::Write) => true,
            (TestCap::Admin, _) => true,
            _ => false,
        }
    }

    fn contains(&self, child: &TestCap) -> bool {
        match (self, child) {
            (TestCap::Admin, _) => true,
            (TestCap::Delegate, TestCap::Delegate) => true,
            (a, b) => a == b,
        }
    }

    fn is_delegate(&self) -> bool {
        matches!(self, TestCap::Delegate)
    }
}

#[test]
fn roundtrip_encode_decode() {
    let key = iroh::SecretKey::from([1u8; 32]);
    let token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Read)
        .with_lifetime(Duration::from_secs(3600))
        .build()
        .unwrap();

    let encoded = token.encode().unwrap();
    let decoded = crate::CapabilityToken::<TestCap>::decode(&encoded).unwrap();
    assert_eq!(decoded.capabilities, vec![TestCap::Read]);
}

#[test]
fn base64_roundtrip() {
    let key = iroh::SecretKey::from([2u8; 32]);
    let token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Write)
        .build()
        .unwrap();

    let b64 = token.to_base64().unwrap();
    let decoded = crate::CapabilityToken::<TestCap>::from_base64(&b64).unwrap();
    assert_eq!(decoded.capabilities, vec![TestCap::Write]);
}

#[test]
fn verify_valid_token() {
    let key = iroh::SecretKey::from([3u8; 32]);
    let token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Read)
        .build()
        .unwrap();

    let verifier = TokenVerifier::<TestCap>::new();
    verifier.verify(&token, None).unwrap();
}

#[test]
fn verify_rejects_tampered_signature() {
    let key = iroh::SecretKey::from([4u8; 32]);
    let mut token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Read)
        .build()
        .unwrap();

    token.signature[0] ^= 0xff;

    let verifier = TokenVerifier::<TestCap>::new();
    assert!(matches!(verifier.verify(&token, None), Err(AuthError::InvalidSignature)));
}

#[test]
fn authorize_read_op() {
    let key = iroh::SecretKey::from([5u8; 32]);
    let token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Read)
        .build()
        .unwrap();

    let verifier = TokenVerifier::<TestCap>::new();
    verifier.authorize(&token, &TestOp::Read, None).unwrap();
    assert!(verifier.authorize(&token, &TestOp::Write, None).is_err());
}

#[test]
fn admin_authorizes_everything() {
    let key = iroh::SecretKey::from([6u8; 32]);
    let token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Admin)
        .build()
        .unwrap();

    let verifier = TokenVerifier::<TestCap>::new();
    verifier.authorize(&token, &TestOp::Read, None).unwrap();
    verifier.authorize(&token, &TestOp::Write, None).unwrap();
}

#[test]
fn revoked_token_rejected() {
    let key = iroh::SecretKey::from([7u8; 32]);
    let token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Read)
        .with_random_nonce()
        .build()
        .unwrap();

    let verifier = TokenVerifier::<TestCap>::new();
    verifier.verify(&token, None).unwrap();

    verifier.revoke_token(&token).unwrap();
    assert!(matches!(verifier.verify(&token, None), Err(AuthError::TokenRevoked)));
}

#[test]
fn delegation_two_level() {
    let root_key = iroh::SecretKey::from([8u8; 32]);
    let child_key = iroh::SecretKey::from([9u8; 32]);

    let root_token = TokenBuilder::<TestCap>::new(root_key)
        .with_capability(TestCap::Admin)
        .with_capability(TestCap::Delegate)
        .build()
        .unwrap();

    let child_token = TokenBuilder::<TestCap>::new(child_key)
        .with_capability(TestCap::Read)
        .delegated_from(root_token.clone())
        .build()
        .unwrap();

    assert_eq!(child_token.delegation_depth, 1);

    let verifier = TokenVerifier::<TestCap>::new()
        .with_trusted_root(root_token.issuer);
    verifier.register_parent_token(root_token).unwrap();
    verifier.verify(&child_token, None).unwrap();
    verifier.authorize(&child_token, &TestOp::Read, None).unwrap();
}

#[test]
fn delegation_three_level() {
    let root_key = iroh::SecretKey::from([10u8; 32]);
    let mid_key = iroh::SecretKey::from([11u8; 32]);
    let leaf_key = iroh::SecretKey::from([12u8; 32]);

    let root = TokenBuilder::<TestCap>::new(root_key)
        .with_capability(TestCap::Admin)
        .with_capability(TestCap::Delegate)
        .build()
        .unwrap();

    let mid = TokenBuilder::<TestCap>::new(mid_key)
        .with_capability(TestCap::Read)
        .with_capability(TestCap::Delegate)
        .delegated_from(root.clone())
        .build()
        .unwrap();

    let leaf = TokenBuilder::<TestCap>::new(leaf_key)
        .with_capability(TestCap::Read)
        .delegated_from(mid.clone())
        .build()
        .unwrap();

    assert_eq!(leaf.delegation_depth, 2);

    let verifier = TokenVerifier::<TestCap>::new()
        .with_trusted_root(root.issuer);
    verifier.register_parent_token(root).unwrap();
    verifier.register_parent_token(mid).unwrap();
    verifier.verify(&leaf, None).unwrap();
}

#[test]
fn escalation_prevented() {
    let root_key = iroh::SecretKey::from([13u8; 32]);
    let child_key = iroh::SecretKey::from([14u8; 32]);

    let root_token = TokenBuilder::<TestCap>::new(root_key)
        .with_capability(TestCap::Read)
        .with_capability(TestCap::Delegate)
        .build()
        .unwrap();

    let result = TokenBuilder::<TestCap>::new(child_key)
        .with_capability(TestCap::Write)
        .delegated_from(root_token)
        .build();

    assert!(matches!(result, Err(AuthError::CapabilityEscalation { .. })));
}

#[test]
fn delegation_without_delegate_cap_rejected() {
    let root_key = iroh::SecretKey::from([15u8; 32]);
    let child_key = iroh::SecretKey::from([16u8; 32]);

    let root_token = TokenBuilder::<TestCap>::new(root_key)
        .with_capability(TestCap::Read)
        .build()
        .unwrap();

    let result = TokenBuilder::<TestCap>::new(child_key)
        .with_capability(TestCap::Read)
        .delegated_from(root_token)
        .build();

    assert!(matches!(result, Err(AuthError::DelegationNotAllowed)));
}

#[test]
fn audience_enforcement() {
    let key = iroh::SecretKey::from([17u8; 32]);
    let audience_key = iroh::SecretKey::from([18u8; 32]);
    let wrong_key = iroh::SecretKey::from([19u8; 32]);

    let token = TokenBuilder::<TestCap>::new(key)
        .with_capability(TestCap::Read)
        .for_key(audience_key.public())
        .build()
        .unwrap();

    let verifier = TokenVerifier::<TestCap>::new();

    // Correct audience
    verifier.verify(&token, Some(&audience_key.public())).unwrap();

    // Wrong audience
    assert!(matches!(
        verifier.verify(&token, Some(&wrong_key.public())),
        Err(AuthError::WrongAudience { .. })
    ));

    // No audience provided
    assert!(matches!(
        verifier.verify(&token, None),
        Err(AuthError::AudienceRequired)
    ));
}

#[test]
fn trusted_root_enforcement() {
    let trusted_key = iroh::SecretKey::from([20u8; 32]);
    let untrusted_key = iroh::SecretKey::from([21u8; 32]);

    let trusted_token = TokenBuilder::<TestCap>::new(trusted_key.clone())
        .with_capability(TestCap::Read)
        .build()
        .unwrap();

    let untrusted_token = TokenBuilder::<TestCap>::new(untrusted_key)
        .with_capability(TestCap::Read)
        .build()
        .unwrap();

    let verifier = TokenVerifier::<TestCap>::new()
        .with_trusted_root(trusted_key.public());

    verifier.verify(&trusted_token, None).unwrap();
    assert!(matches!(verifier.verify(&untrusted_token, None), Err(AuthError::UntrustedRoot)));
}

#[test]
fn verify_with_chain() {
    let root_key = iroh::SecretKey::from([22u8; 32]);
    let child_key = iroh::SecretKey::from([23u8; 32]);

    let root = TokenBuilder::<TestCap>::new(root_key.clone())
        .with_capability(TestCap::Admin)
        .with_capability(TestCap::Delegate)
        .build()
        .unwrap();

    let child = TokenBuilder::<TestCap>::new(child_key)
        .with_capability(TestCap::Read)
        .delegated_from(root.clone())
        .build()
        .unwrap();

    let verifier = TokenVerifier::<TestCap>::new()
        .with_trusted_root(root_key.public());

    // Without chain — fails (parent not cached)
    assert!(verifier.verify(&child, None).is_err());

    // With explicit chain — works
    verifier.verify_with_chain(&child, &[root], None).unwrap();
}
