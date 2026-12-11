#![no_std]
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash, symbol_short,
    Bytes, BytesN, Env, Symbol, Vec,
};

const OWNER_KEY: Symbol = symbol_short!("owner");

/// Extend instance storage when its TTL drops below ~30 days (5s ledgers).
const INSTANCE_TTL_THRESHOLD: u32 = 518_400;
/// Extend instance storage to ~60 days.
const INSTANCE_TTL_EXTEND_TO: u32 = 1_036_800;

/// Upper bound for clientDataJSON accepted by `__check_auth`.
const MAX_CLIENT_DATA_LEN: usize = 1024;

/// Authenticator data flags (WebAuthn §6.1).
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AccError {
    NotInitialized = 1,
    AlreadyInitialized = 2,
    AuthFailed = 3,
    ChallengeMismatch = 4,
    InvalidClientData = 5,
    InvalidAuthenticatorData = 6,
    UserNotVerified = 7,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebAuthnSignature {
    pub authenticator_data: Bytes,
    pub client_data_json: Bytes,
    pub signature: BytesN<64>,
}

#[contract]
pub struct SmartAccount;

#[contractimpl]
impl SmartAccount {
    /// Sets the owner key atomically with deployment, so there is no window in
    /// which a third party can claim an uninitialized account.
    pub fn __constructor(env: Env, public_key: BytesN<65>) {
        env.storage().instance().set(&OWNER_KEY, &public_key);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    }

    pub fn get_owner(env: Env) -> Result<BytesN<65>, AccError> {
        env.storage()
            .instance()
            .get(&OWNER_KEY)
            .ok_or(AccError::NotInitialized)
    }
}

#[contractimpl]
impl CustomAccountInterface for SmartAccount {
    type Signature = WebAuthnSignature;
    type Error = AccError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: WebAuthnSignature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), AccError> {
        let owner_pk: BytesN<65> = env
            .storage()
            .instance()
            .get(&OWNER_KEY)
            .ok_or(AccError::NotInitialized)?;

        // 1. Authenticator data must be at least rpIdHash(32) + flags(1) + signCount(4),
        //    and the user must have been present and verified.
        if signature.authenticator_data.len() < 37 {
            return Err(AccError::InvalidAuthenticatorData);
        }
        let flags = signature
            .authenticator_data
            .get(32)
            .ok_or(AccError::InvalidAuthenticatorData)?;
        if flags & FLAG_USER_PRESENT == 0 || flags & FLAG_USER_VERIFIED == 0 {
            return Err(AccError::UserNotVerified);
        }

        // 2. The WebAuthn challenge must be exactly this authorization's payload.
        //    Without this check any past signature could be replayed for any action.
        verify_client_data(&signature.client_data_json, &signature_payload)?;

        // 3. signed message = sha256(authenticatorData || sha256(clientDataJSON))
        let client_data_hash: Hash<32> = env.crypto().sha256(&signature.client_data_json);
        let mut signed_data = signature.authenticator_data.clone();
        let client_data_bytes: Bytes = client_data_hash.to_bytes().into();
        signed_data.append(&client_data_bytes);
        let message_hash: Hash<32> = env.crypto().sha256(&signed_data);

        // 4. Verify secp256r1 signature (panics on failure; requires low-S).
        env.crypto()
            .secp256r1_verify(&owner_pk, &message_hash, &signature.signature);

        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

        Ok(())
    }
}

/// Checks that clientDataJSON has `"type":"webauthn.get"` and
/// `"challenge":"<base64url(signature_payload)>"`.
fn verify_client_data(client_data_json: &Bytes, payload: &Hash<32>) -> Result<(), AccError> {
    let len = client_data_json.len() as usize;
    if len == 0 || len > MAX_CLIENT_DATA_LEN {
        return Err(AccError::InvalidClientData);
    }
    let mut buf = [0u8; MAX_CLIENT_DATA_LEN];
    client_data_json.copy_into_slice(&mut buf[..len]);
    let json = &buf[..len];

    if !contains(json, b"\"type\":\"webauthn.get\"") {
        return Err(AccError::InvalidClientData);
    }

    const PREFIX: &[u8] = b"\"challenge\":\"";
    let mut expected = [0u8; PREFIX.len() + 43 + 1];
    expected[..PREFIX.len()].copy_from_slice(PREFIX);
    base64url_encode_32(
        &payload.to_array(),
        &mut expected[PREFIX.len()..PREFIX.len() + 43],
    );
    expected[PREFIX.len() + 43] = b'"';

    if !contains(json, &expected) {
        return Err(AccError::ChallengeMismatch);
    }
    Ok(())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Unpadded base64url encoding of 32 bytes (always 43 characters).
fn base64url_encode_32(input: &[u8; 32], out: &mut [u8]) {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut o = 0;
    let mut i = 0;
    // 30 bytes -> 10 full groups -> 40 characters.
    while i < 30 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | input[i + 2] as u32;
        out[o] = ALPHABET[(n >> 18) as usize & 63];
        out[o + 1] = ALPHABET[(n >> 12) as usize & 63];
        out[o + 2] = ALPHABET[(n >> 6) as usize & 63];
        out[o + 3] = ALPHABET[n as usize & 63];
        i += 3;
        o += 4;
    }
    // Remaining 2 bytes -> 3 characters.
    let n = ((input[30] as u32) << 16) | ((input[31] as u32) << 8);
    out[o] = ALPHABET[(n >> 18) as usize & 63];
    out[o + 1] = ALPHABET[(n >> 12) as usize & 63];
    out[o + 2] = ALPHABET[(n >> 6) as usize & 63];
}

mod test;
