#![cfg(test)]
extern crate std;

use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use soroban_sdk::{testutils::BytesN as _, vec, Address, IntoVal};
use std::format;

struct Fixture {
    env: Env,
    contract_id: Address,
    signing_key: SigningKey,
}

fn setup() -> Fixture {
    let env = Env::default();
    let signing_key = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
    let point = signing_key.verifying_key().to_encoded_point(false);
    let pk = BytesN::<65>::from_array(&env, point.as_bytes().try_into().unwrap());
    let contract_id = env.register(SmartAccount, (pk,));
    Fixture {
        env,
        contract_id,
        signing_key,
    }
}

/// Produces a WebAuthn-style assertion over `challenge` the way a browser would.
fn assert_webauthn(f: &Fixture, challenge: &[u8; 32], ty: &str, flags: u8) -> WebAuthnSignature {
    let env = &f.env;
    let mut auth_data = [0u8; 37];
    auth_data[32] = flags;
    let client_data = format!(
        r#"{{"type":"{}","challenge":"{}","origin":"https://example.com","crossOrigin":false}}"#,
        ty,
        URL_SAFE_NO_PAD.encode(challenge)
    );

    let cd_hash = env
        .crypto()
        .sha256(&Bytes::from_slice(env, client_data.as_bytes()));
    let mut msg = std::vec::Vec::from(auth_data);
    msg.extend_from_slice(&cd_hash.to_array());

    let sig: Signature = f.signing_key.sign(&msg);
    let sig = sig.normalize_s().unwrap_or(sig);

    WebAuthnSignature {
        authenticator_data: Bytes::from_slice(env, &auth_data),
        client_data_json: Bytes::from_slice(env, client_data.as_bytes()),
        signature: BytesN::from_array(env, &sig.to_bytes().into()),
    }
}

fn check_auth(f: &Fixture, payload: &BytesN<32>, sig: WebAuthnSignature) -> Result<(), AccError> {
    f.env
        .try_invoke_contract_check_auth::<AccError>(
            &f.contract_id,
            payload,
            sig.into_val(&f.env),
            &vec![&f.env],
        )
        .map_err(|e| e.unwrap())
}

const UP_UV: u8 = FLAG_USER_PRESENT | FLAG_USER_VERIFIED;

#[test]
fn constructor_sets_owner() {
    let f = setup();
    let client = SmartAccountClient::new(&f.env, &f.contract_id);
    let point = f.signing_key.verifying_key().to_encoded_point(false);
    assert_eq!(client.get_owner().to_array().as_slice(), point.as_bytes());
}

#[test]
fn accepts_valid_signature_for_payload() {
    let f = setup();
    let payload = BytesN::<32>::random(&f.env);
    let sig = assert_webauthn(&f, &payload.to_array(), "webauthn.get", UP_UV);
    assert_eq!(check_auth(&f, &payload, sig), Ok(()));
}

#[test]
fn rejects_signature_replayed_for_other_payload() {
    let f = setup();
    let signed_payload = BytesN::<32>::random(&f.env);
    let other_payload = BytesN::<32>::random(&f.env);
    let sig = assert_webauthn(&f, &signed_payload.to_array(), "webauthn.get", UP_UV);
    assert_eq!(
        check_auth(&f, &other_payload, sig),
        Err(AccError::ChallengeMismatch)
    );
}

#[test]
fn rejects_registration_client_data() {
    let f = setup();
    let payload = BytesN::<32>::random(&f.env);
    let sig = assert_webauthn(&f, &payload.to_array(), "webauthn.create", UP_UV);
    assert_eq!(
        check_auth(&f, &payload, sig),
        Err(AccError::InvalidClientData)
    );
}

#[test]
fn rejects_without_user_verification() {
    let f = setup();
    let payload = BytesN::<32>::random(&f.env);
    let sig = assert_webauthn(&f, &payload.to_array(), "webauthn.get", FLAG_USER_PRESENT);
    assert_eq!(
        check_auth(&f, &payload, sig),
        Err(AccError::UserNotVerified)
    );
}

#[test]
fn rejects_tampered_authenticator_data() {
    let f = setup();
    let payload = BytesN::<32>::random(&f.env);
    let mut sig = assert_webauthn(&f, &payload.to_array(), "webauthn.get", UP_UV);
    // Tamper with authenticator data after signing.
    sig.authenticator_data.set(36, 1);
    assert!(f
        .env
        .try_invoke_contract_check_auth::<AccError>(
            &f.contract_id,
            &payload,
            sig.into_val(&f.env),
            &vec![&f.env],
        )
        .is_err());
}

#[test]
fn base64url_matches_reference() {
    let input = [0xfbu8; 32];
    let mut out = [0u8; 43];
    base64url_encode_32(&input, &mut out);
    assert_eq!(
        core::str::from_utf8(&out).unwrap(),
        URL_SAFE_NO_PAD.encode(input)
    );
}
