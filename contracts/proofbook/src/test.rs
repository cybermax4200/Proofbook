#![cfg(test)]

use super::*;
use soroban_sdk::{testutils::Address as _, BytesN, Env};

#[test]
fn test_register_org_and_duplicate() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);

    // First registration succeeds
    client.register_org(&org);

    // Second registration fails with OrgAlreadyRegistered
    let res = client.try_register_org(&org);
    assert_eq!(res, Err(Ok(Error::OrgAlreadyRegistered)));
}

#[test]
fn test_anchor_requires_registration() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    let root = BytesN::from_array(&env, &[1u8; 32]);

    let res = client.try_anchor_checkpoint(&org, &root, &10, &100, &200);
    assert_eq!(res, Err(Ok(Error::OrgNotRegistered)));
}

#[test]
fn test_anchor_period_regression() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    client.register_org(&org);

    let root = BytesN::from_array(&env, &[1u8; 32]);

    // period_end < period_start fails immediately
    let res = client.try_anchor_checkpoint(&org, &root, &10, &300, &200);
    assert_eq!(res, Err(Ok(Error::PeriodRegression)));
}

#[test]
fn test_anchor_chain_and_count_decreased() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    client.register_org(&org);

    let root1 = BytesN::from_array(&env, &[1u8; 32]);
    let root2 = BytesN::from_array(&env, &[2u8; 32]);

    // Empty checkpoint (record_count == 0) fails
    let res_zero = client.try_anchor_checkpoint(&org, &root1, &0, &1000, &2000);
    assert_eq!(res_zero, Err(Ok(Error::CountDecreased)));

    // Checkpoint 1
    let id1 = client.anchor_checkpoint(&org, &root1, &10, &1000, &2000);
    assert_eq!(id1, 1);

    let cp1 = client.get_checkpoint(&org, &1);
    assert_eq!(cp1.id, 1);
    assert_eq!(cp1.root, root1);
    assert_eq!(cp1.prev_root, BytesN::from_array(&env, &[0u8; 32]));
    assert_eq!(cp1.record_count, 10);
    assert_eq!(cp1.period_start, 1000);
    assert_eq!(cp1.period_end, 2000);

    // Checkpoint 2 with decreased count fails
    let res = client.try_anchor_checkpoint(&org, &root2, &9, &2000, &3000);
    assert_eq!(res, Err(Ok(Error::CountDecreased)));

    // Checkpoint 2 with unchanged count fails (must strictly advance)
    let res_same = client.try_anchor_checkpoint(&org, &root2, &10, &2000, &3000);
    assert_eq!(res_same, Err(Ok(Error::CountDecreased)));

    // Checkpoint 2 with period before cp1 period_end fails
    let res2 = client.try_anchor_checkpoint(&org, &root2, &15, &1999, &3000);
    assert_eq!(res2, Err(Ok(Error::PeriodRegression)));

    // Valid Checkpoint 2 succeeds
    let id2 = client.anchor_checkpoint(&org, &root2, &15, &2000, &3000);
    assert_eq!(id2, 2);

    let cp2 = client.get_checkpoint(&org, &2);
    assert_eq!(cp2.id, 2);
    assert_eq!(cp2.root, root2);
    assert_eq!(cp2.prev_root, root1); // Chain linkage verified!
    assert_eq!(cp2.record_count, 15);

    // Latest checkpoint getter
    let latest = client.latest_checkpoint(&org);
    assert_eq!(latest.id, 2);
    assert_eq!(latest.root, root2);
}

#[test]
fn test_auditor_witnessing_flow() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    let auditor = Address::generate(&env);
    let root = BytesN::from_array(&env, &[42u8; 32]);
    let wrong_root = BytesN::from_array(&env, &[99u8; 32]);

    client.register_org(&org);
    let cp_id = client.anchor_checkpoint(&org, &root, &5, &100, &200);

    // Witnessing before authorization fails
    let res = client.try_witness_checkpoint(&org, &cp_id, &auditor, &root);
    assert_eq!(res, Err(Ok(Error::AuditorNotAuthorized)));

    // Authorize auditor
    assert!(!client.is_authorized_auditor(&org, &auditor));
    client.authorize_auditor(&org, &auditor);
    assert!(client.is_authorized_auditor(&org, &auditor));

    // Witnessing with mismatched root fails
    let res_mismatch = client.try_witness_checkpoint(&org, &cp_id, &auditor, &wrong_root);
    assert_eq!(res_mismatch, Err(Ok(Error::RootMismatch)));

    // Successful witness
    assert!(!client.is_witnessed_by(&org, &cp_id, &auditor));
    assert_eq!(client.get_witness_ledger(&org, &cp_id, &auditor), None);
    client.witness_checkpoint(&org, &cp_id, &auditor, &root);
    assert!(client.is_witnessed_by(&org, &cp_id, &auditor));
    assert_eq!(
        client.get_witness_ledger(&org, &cp_id, &auditor),
        Some(env.ledger().sequence())
    );

    // Duplicate witness fails
    let res_dup = client.try_witness_checkpoint(&org, &cp_id, &auditor, &root);
    assert_eq!(res_dup, Err(Ok(Error::AlreadyWitnessed)));

    // Revoke auditor
    client.revoke_auditor(&org, &auditor);
    assert!(!client.is_authorized_auditor(&org, &auditor));

    // Revoking an already-revoked auditor fails with AuditorNotAuthorized
    let res_revoke_again = client.try_revoke_auditor(&org, &auditor);
    assert_eq!(res_revoke_again, Err(Ok(Error::AuditorNotAuthorized)));

    // Future witness on another checkpoint fails because revoked
    let root_b = BytesN::from_array(&env, &[43u8; 32]);
    let cp_b = client.anchor_checkpoint(&org, &root_b, &6, &200, &300);
    let res_revoked = client.try_witness_checkpoint(&org, &cp_b, &auditor, &root_b);
    assert_eq!(res_revoked, Err(Ok(Error::AuditorNotAuthorized)));

    // TTL extension helper works for valid checkpoint and fails for nonexistent one
    client.extend_checkpoint_ttl(&org, &cp_id);
    let res_ttl_missing = client.try_extend_checkpoint_ttl(&org, &999);
    assert_eq!(res_ttl_missing, Err(Ok(Error::CheckpointNotFound)));
}

#[test]
#[should_panic(expected = "Auth")]
fn test_unauthorized_anchor_rejected_without_auth() {
    let env = Env::default();
    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    let root = BytesN::from_array(&env, &[7u8; 32]);

    // Calling anchor_checkpoint without org auth must fail
    client.anchor_checkpoint(&org, &root, &1, &100, &200);
}

#[test]
fn test_zero_root_rejected_and_checkpoint_count() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    client.register_org(&org);

    assert_eq!(client.checkpoint_count(&org), 0);

    let zero_root = BytesN::from_array(&env, &[0u8; 32]);
    let res = client.try_anchor_checkpoint(&org, &zero_root, &1, &100, &200);
    assert_eq!(res, Err(Ok(Error::InvalidRoot)));
    assert_eq!(client.checkpoint_count(&org), 0);

    let root1 = BytesN::from_array(&env, &[1u8; 32]);
    client.anchor_checkpoint(&org, &root1, &5, &100, &200);
    assert_eq!(client.checkpoint_count(&org), 1);

    let root2 = BytesN::from_array(&env, &[2u8; 32]);
    client.anchor_checkpoint(&org, &root2, &10, &200, &300);
    assert_eq!(client.checkpoint_count(&org), 2);
}

#[test]
fn test_extend_witness_ttl() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    let auditor = Address::generate(&env);
    let root = BytesN::from_array(&env, &[11u8; 32]);

    client.register_org(&org);
    let cp_id = client.anchor_checkpoint(&org, &root, &3, &100, &200);
    client.authorize_auditor(&org, &auditor);

    let res_missing = client.try_extend_witness_ttl(&org, &cp_id, &auditor);
    assert_eq!(res_missing, Err(Ok(Error::WitnessNotFound)));

    client.witness_checkpoint(&org, &cp_id, &auditor, &root);
    client.extend_witness_ttl(&org, &cp_id, &auditor);
}

#[test]
fn test_is_org_registered_and_extend_auditor_ttl() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    let auditor = Address::generate(&env);

    assert!(!client.is_org_registered(&org));
    client.register_org(&org);
    assert!(client.is_org_registered(&org));

    let res_unauth = client.try_extend_auditor_ttl(&org, &auditor);
    assert_eq!(res_unauth, Err(Ok(Error::AuditorNotAuthorized)));

    client.authorize_auditor(&org, &auditor);
    client.extend_auditor_ttl(&org, &auditor);

    client.revoke_auditor(&org, &auditor);
    let res_revoked = client.try_extend_auditor_ttl(&org, &auditor);
    assert_eq!(res_revoked, Err(Ok(Error::AuditorNotAuthorized)));
}

#[test]
fn test_revoked_auditor_cannot_witness_new_checkpoint() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    let auditor = Address::generate(&env);
    let root1 = BytesN::from_array(&env, &[11u8; 32]);
    let root2 = BytesN::from_array(&env, &[22u8; 32]);

    client.register_org(&org);
    client.authorize_auditor(&org, &auditor);

    let cp1 = client.anchor_checkpoint(&org, &root1, &2, &100, &200);
    client.witness_checkpoint(&org, &cp1, &auditor, &root1);
    assert!(client.is_witnessed_by(&org, &cp1, &auditor));

    client.revoke_auditor(&org, &auditor);
    assert!(!client.is_authorized_auditor(&org, &auditor));

    let cp2 = client.anchor_checkpoint(&org, &root2, &4, &200, &300);
    let res = client.try_witness_checkpoint(&org, &cp2, &auditor, &root2);
    assert_eq!(res, Err(Ok(Error::AuditorNotAuthorized)));
    // Historical witness on cp1 remains intact
    assert!(client.is_witnessed_by(&org, &cp1, &auditor));
}

fn pb1_internal(env: &Env, left: &BytesN<32>, right: &BytesN<32>) -> BytesN<32> {
    let mut payload = Bytes::new(env);
    payload.push_back(0x01);
    payload.extend_from_array(&left.to_array());
    payload.extend_from_array(&right.to_array());
    env.crypto().sha256(&payload).into()
}

#[test]
fn test_verify_leaf_inclusion_single_and_multi_leaf() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    client.register_org(&org);

    // 1. Single-leaf checkpoint: root == leaf, empty proof
    let leaf_only = BytesN::from_array(&env, &[0xAAu8; 32]);
    let cp1 = client.anchor_checkpoint(&org, &leaf_only, &1, &100, &200);
    let empty_proof: Vec<ProofStep> = Vec::new(&env);
    assert!(client.verify_leaf_inclusion(&org, &cp1, &leaf_only, &empty_proof));

    let wrong_leaf = BytesN::from_array(&env, &[0xBBu8; 32]);
    assert!(!client.verify_leaf_inclusion(&org, &cp1, &wrong_leaf, &empty_proof));

    // 2. 3-leaf PB1 tree with odd-node promotion:
    //    n01 = H(0x01 || l0 || l1)
    //    root = H(0x01 || n01 || l2)
    let l0 = BytesN::from_array(&env, &[1u8; 32]);
    let l1 = BytesN::from_array(&env, &[2u8; 32]);
    let l2 = BytesN::from_array(&env, &[3u8; 32]);
    let n01 = pb1_internal(&env, &l0, &l1);
    let root = pb1_internal(&env, &n01, &l2);

    let cp2 = client.anchor_checkpoint(&org, &root, &4, &200, &300);

    // Proof for l0: right sibling l1, right sibling l2
    let mut proof_l0: Vec<ProofStep> = Vec::new(&env);
    proof_l0.push_back(ProofStep {
        is_left: false,
        hash: l1.clone(),
    });
    proof_l0.push_back(ProofStep {
        is_left: false,
        hash: l2.clone(),
    });
    assert!(client.verify_leaf_inclusion(&org, &cp2, &l0, &proof_l0));
    assert!(!client.verify_leaf_inclusion(&org, &cp2, &l1, &proof_l0));

    // Proof for promoted l2: left sibling n01
    let mut proof_l2: Vec<ProofStep> = Vec::new(&env);
    proof_l2.push_back(ProofStep {
        is_left: true,
        hash: n01,
    });
    assert!(client.verify_leaf_inclusion(&org, &cp2, &l2, &proof_l2));

    // Missing checkpoint returns CheckpointNotFound
    let missing = client.try_verify_leaf_inclusion(&org, &99, &l0, &proof_l0);
    assert_eq!(missing, Err(Ok(Error::CheckpointNotFound)));
}

#[test]
fn test_count_witnesses_deduplicates_auditors() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);

    let org = Address::generate(&env);
    let auditor1 = Address::generate(&env);
    let auditor2 = Address::generate(&env);
    let auditor3 = Address::generate(&env);
    let root = BytesN::from_array(&env, &[0x42u8; 32]);

    client.register_org(&org);
    client.authorize_auditor(&org, &auditor1);
    client.authorize_auditor(&org, &auditor2);

    let cp1 = client.anchor_checkpoint(&org, &root, &5, &100, &200);
    client.witness_checkpoint(&org, &cp1, &auditor1, &root);

    // Duplicate auditor1 must only count once
    let mut list_dup: Vec<Address> = Vec::new(&env);
    list_dup.push_back(auditor1.clone());
    list_dup.push_back(auditor1.clone());
    list_dup.push_back(auditor3.clone());
    assert_eq!(client.count_witnesses(&org, &cp1, &list_dup), 1);

    client.witness_checkpoint(&org, &cp1, &auditor2, &root);
    let mut list_all: Vec<Address> = Vec::new(&env);
    list_all.push_back(auditor1);
    list_all.push_back(auditor2);
    list_all.push_back(auditor3);
    assert_eq!(client.count_witnesses(&org, &cp1, &list_all), 2);
}

#[contract]
pub struct MockZkVerifier;

#[contractimpl]
impl MockZkVerifier {
    pub fn verify(_env: Env, proof: Bytes, public_inputs: Vec<BytesN<32>>) -> bool {
        // Accepts non-empty proof whose marker byte is 0x01 and has at least 1 public input
        proof.len() > 0 && proof.get(0) == Some(0x01) && public_inputs.len() >= 1
    }
}

#[test]
fn test_verify_zk_statement_binds_checkpoint_root() {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(Proofbook, ());
    let client = ProofbookClient::new(&env, &contract_id);
    let verifier_id = env.register(MockZkVerifier, ());

    let org = Address::generate(&env);
    let root = BytesN::from_array(&env, &[0x55u8; 32]);
    let wrong_root = BytesN::from_array(&env, &[0x66u8; 32]);

    client.register_org(&org);
    let cp1 = client.anchor_checkpoint(&org, &root, &10, &100, &200);

    let mut valid_inputs: Vec<BytesN<32>> = Vec::new(&env);
    valid_inputs.push_back(root.clone());

    let mut valid_proof = Bytes::new(&env);
    valid_proof.push_back(0x01);

    // 1. Fails before verifier is configured
    let res_missing = client.try_verify_zk_statement(&org, &cp1, &valid_proof, &valid_inputs);
    assert_eq!(res_missing, Err(Ok(Error::ZkVerifierNotConfigured)));

    // 2. Configure pluggable Noir / RISC Zero verifier
    client.set_zk_verifier(&org, &verifier_id);
    assert_eq!(client.get_zk_verifier(&org), Some(verifier_id));

    // 3. Valid proof bound to checkpoint root passes
    assert!(client.verify_zk_statement(&org, &cp1, &valid_proof, &valid_inputs));

    // 4. Invalid proof fails
    let mut bad_proof = Bytes::new(&env);
    bad_proof.push_back(0x00);
    assert!(!client.verify_zk_statement(&org, &cp1, &bad_proof, &valid_inputs));

    // 5. Proof bound to a different root is rejected
    let mut wrong_inputs: Vec<BytesN<32>> = Vec::new(&env);
    wrong_inputs.push_back(wrong_root);
    let res_mismatch = client.try_verify_zk_statement(&org, &cp1, &valid_proof, &wrong_inputs);
    assert_eq!(res_mismatch, Err(Ok(Error::RootMismatch)));

    // 6. Empty public inputs rejected
    let empty_inputs: Vec<BytesN<32>> = Vec::new(&env);
    let res_empty = client.try_verify_zk_statement(&org, &cp1, &valid_proof, &empty_inputs);
    assert_eq!(res_empty, Err(Ok(Error::RootMismatch)));
}
