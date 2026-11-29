#![no_std]
use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash, symbol_short,
    Bytes, BytesN, Env, Symbol, Vec,
};

const OWNER_KEY: Symbol = symbol_short!("owner");

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum AccError {
    NotInitialized = 1,
    AlreadyInitialized = 2,
    AuthFailed = 3,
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
    pub fn init(env: Env, public_key: BytesN<65>) -> Result<(), AccError> {
        if env.storage().instance().has(&OWNER_KEY) {
            return Err(AccError::AlreadyInitialized);
        }
        env.storage().instance().set(&OWNER_KEY, &public_key);
        Ok(())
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
        _signature_payload: Hash<32>,
        signature: WebAuthnSignature,
        _auth_contexts: Vec<Context>,
    ) -> Result<(), AccError> {
        let owner_pk: BytesN<65> = env
            .storage()
            .instance()
            .get(&OWNER_KEY)
            .ok_or(AccError::NotInitialized)?;

        // 1. Compute SHA-256 hash of clientDataJSON
        let client_data_hash: Hash<32> = env.crypto().sha256(&signature.client_data_json);

        // 2. Concatenate authenticatorData + sha256(clientDataJSON)
        let mut signed_data = signature.authenticator_data.clone();
        let client_data_bytes: Bytes = client_data_hash.to_bytes().into();
        signed_data.append(&client_data_bytes);

        // 3. Compute SHA-256 of the combined signed message
        let message_hash: Hash<32> = env.crypto().sha256(&signed_data);

        // 4. Verify secp256r1 signature
        env.crypto().secp256r1_verify(&owner_pk, &message_hash, &signature.signature);

        Ok(())
    }
}
mod test;
