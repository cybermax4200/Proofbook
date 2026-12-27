#![cfg(test)]

use super::*;
use proofbook::{Proofbook, ProofbookClient as PbClient};
use soroban_sdk::{
    testutils::Address as _,
    token::{Client as TokenClient, StellarAssetClient},
    Address, Bytes, BytesN, Env, Vec,
};

fn create_token<'a>(env: &Env, admin: &Address) -> (TokenClient<'a>, StellarAssetClient<'a>) {
    let sac = env.register_stellar_asset_contract_v2(admin.clone());
    (
        TokenClient::new(env, &sac.address()),
        StellarAssetClient::new(env, &sac.address()),
    )
}

fn pb1_internal(env: &Env, left: &BytesN<32>, right: &BytesN<32>) -> BytesN<32> {
    let mut payload = Bytes::new(env);
    payload.push_back(0x01);
    payload.extend_from_array(&left.to_array());
    payload.extend_from_array(&right.to_array());
    env.crypto().sha256(&payload).into()
}

#[test]
fn test_audit_gated_grant_milestone_release_flow() {
    let env = Env::default();
    env.mock_all_auths();

    let token_admin = Address::generate(&env);
    let donor = Address::generate(&env);
    let org = Address::generate(&env);
    let auditor1 = Address::generate(&env);
    let auditor2 = Address::generate(&env);

    let (token, token_sac) = create_token(&env, &token_admin);
    token_sac.mint(&donor, &1_000_000);

    // Deploy Proofbook & GrantVault
    let pb_id = env.register(Proofbook, ());
    let pb = PbClient::new(&env, &pb_id);

    let vault_id = env.register(GrantVault, ());
    let vault = GrantVaultClient::new(&env, &vault_id);

    // Register org & authorize 2 auditors
    pb.register_org(&org);
    pb.authorize_auditor(&org, &auditor1);
    pb.authorize_auditor(&org, &auditor2);

    // Fund a 2-of-2 auditor-gated grant of 1,000,000
    let mut auditors: Vec<Address> = Vec::new(&env);
    auditors.push_back(auditor1.clone());
    auditors.push_back(auditor2.clone());

    let grant_id = vault.create_grant(
        &donor,
        &org,
        &token.address,
        &1_000_000,
        &pb_id,
        &auditors,
        &2,
    );
    assert_eq!(token.balance(&donor), 0);
    assert_eq!(token.balance(&vault_id), 1_000_000);

    // Org anchors Checkpoint #1 (2-leaf Merkle tree)
    let l0 = BytesN::from_array(&env, &[0x11u8; 32]);
    let l1 = BytesN::from_array(&env, &[0x22u8; 32]);
    let root1 = pb1_internal(&env, &l0, &l1);
    let cp1 = pb.anchor_checkpoint(&org, &root1, &2, &100, &200);

    let mut proof_l0: Vec<ProofStep> = Vec::new(&env);
    proof_l0.push_back(ProofStep {
        is_left: false,
        hash: l1.clone(),
    });

    // 1. Fails before any witness
    let res_no_wit = vault.try_release_milestone(&grant_id, &1, &400_000, &cp1, &l0, &proof_l0);
    assert_eq!(res_no_wit, Err(Ok(VaultError::InsufficientWitnesses)));

    // 2. Fails with only 1 of 2 witnesses
    pb.witness_checkpoint(&org, &cp1, &auditor1, &root1);
    let res_one_wit = vault.try_release_milestone(&grant_id, &1, &400_000, &cp1, &l0, &proof_l0);
    assert_eq!(res_one_wit, Err(Ok(VaultError::InsufficientWitnesses)));

    // 3. 2nd auditor witnesses -> fails with wrong leaf/proof
    pb.witness_checkpoint(&org, &cp1, &auditor2, &root1);
    let wrong_leaf = BytesN::from_array(&env, &[0x99u8; 32]);
    let res_bad_proof =
        vault.try_release_milestone(&grant_id, &1, &400_000, &cp1, &wrong_leaf, &proof_l0);
    assert_eq!(res_bad_proof, Err(Ok(VaultError::InvalidInclusionProof)));

    // 4. Succeeds with 2-of-2 witnesses AND valid PB1 proof
    vault.release_milestone(&grant_id, &1, &400_000, &cp1, &l0, &proof_l0);
    assert_eq!(token.balance(&org), 400_000);
    assert_eq!(token.balance(&vault_id), 600_000);
    assert!(vault.is_milestone_released(&grant_id, &1));

    // 5. Cannot re-release same milestone
    let res_dup_m = vault.try_release_milestone(&grant_id, &1, &100_000, &cp1, &l0, &proof_l0);
    assert_eq!(res_dup_m, Err(Ok(VaultError::AlreadyReleased)));

    // 6. Cannot reuse cp1 for milestone #2
    let res_reuse = vault.try_release_milestone(&grant_id, &2, &100_000, &cp1, &l0, &proof_l0);
    assert_eq!(res_reuse, Err(Ok(VaultError::CheckpointReused)));

    // 7. Milestone #2 with new checkpoint #2 (single leaf)
    let leaf2 = BytesN::from_array(&env, &[0x33u8; 32]);
    let cp2 = pb.anchor_checkpoint(&org, &leaf2, &3, &200, &300);
    pb.witness_checkpoint(&org, &cp2, &auditor1, &leaf2);
    pb.witness_checkpoint(&org, &cp2, &auditor2, &leaf2);

    let empty_proof: Vec<ProofStep> = Vec::new(&env);
    vault.release_milestone(&grant_id, &2, &250_000, &cp2, &leaf2, &empty_proof);
    assert_eq!(token.balance(&org), 650_000);
    assert_eq!(token.balance(&vault_id), 350_000);

    // 8. Donor cancels remaining 350,000
    let refunded = vault.cancel_and_refund(&grant_id);
    assert_eq!(refunded, 350_000);
    assert_eq!(token.balance(&donor), 350_000);
    assert_eq!(token.balance(&vault_id), 0);

    // 9. Further releases fail on cancelled grant
    let res_cancelled = vault.try_release_milestone(&grant_id, &3, &100_000, &cp2, &leaf2, &empty_proof);
    assert_eq!(res_cancelled, Err(Ok(VaultError::GrantCancelled)));
}
