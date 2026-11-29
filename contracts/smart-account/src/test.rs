#![cfg(test)]

use super::*;
use soroban_sdk::{BytesN, Env};

#[test]
fn test_init_and_get_owner() {
    let env = Env::default();
    let contract_id = env.register(SmartAccount, ());
    let client = SmartAccountClient::new(&env, &contract_id);

    let dummy_pk_bytes = [4u8; 65];
    let pk = BytesN::from_array(&env, &dummy_pk_bytes);

    client.init(&pk);
    let owner = client.get_owner();
    assert_eq!(owner, pk);
}

#[test]
fn test_cannot_initialize_twice() {
    let env = Env::default();
    let contract_id = env.register(SmartAccount, ());
    let client = SmartAccountClient::new(&env, &contract_id);

    let dummy_pk_bytes = [4u8; 65];
    let pk = BytesN::from_array(&env, &dummy_pk_bytes);

    client.init(&pk);
    let second_res = client.try_init(&pk);
    assert_eq!(second_res, Err(Ok(AccError::AlreadyInitialized)));
}
