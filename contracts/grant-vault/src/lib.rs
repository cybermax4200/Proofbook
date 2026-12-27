#![no_std]
use soroban_sdk::{
    contract, contractclient, contracterror, contractimpl, contracttype, symbol_short, token,
    Address, BytesN, Env, Vec,
};

const TTL_THRESHOLD: u32 = 518_400; // ~30 days at ~5s ledgers
const TTL_EXTEND_TO: u32 = 3_110_400; // ~180 days; clamp to network max

/// Subset of the Proofbook contract interface used for cross-contract verification.
#[contractclient(name = "ProofbookClient")]
pub trait ProofbookInterface {
    fn count_witnesses(env: Env, org: Address, checkpoint_id: u32, auditors: Vec<Address>) -> u32;
    fn verify_leaf_inclusion(
        env: Env,
        org: Address,
        checkpoint_id: u32,
        leaf: BytesN<32>,
        proof: Vec<ProofStep>,
    ) -> bool;
}

/// PB1 Merkle proof step (must match `proofbook::ProofStep` XDR layout).
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofStep {
    pub is_left: bool,
    pub hash: BytesN<32>,
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum VaultError {
    GrantNotFound = 1,
    InvalidAmount = 2,
    InvalidQuorum = 3,
    AlreadyReleased = 4,
    GrantCancelled = 5,
    InsufficientWitnesses = 6,
    InvalidInclusionProof = 7,
    CheckpointReused = 8,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Grant {
    pub id: u32,
    pub donor: Address,
    pub recipient_org: Address,
    pub token: Address,
    pub total_amount: i128,
    pub released_amount: i128,
    pub proofbook_contract: Address,
    pub auditors: Vec<Address>,
    pub required_witnesses: u32,
    pub last_checkpoint_id: u32,
    pub cancelled: bool,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    NextGrantId,
    Grant(u32),
    MilestoneReleased(u32, u32), // (grant_id, milestone_id) -> bool
}

#[contract]
pub struct GrantVault;

#[contractimpl]
impl GrantVault {
    /// Creates an audit-gated grant escrow funded by `donor` in `token`.
    ///
    /// Funds remain locked in this contract until a milestone is released with
    /// proof that `recipient_org` anchored a checkpoint on `proofbook_contract`
    /// witnessed by at least `required_witnesses` distinct auditors from `auditors`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_grant(
        env: Env,
        donor: Address,
        recipient_org: Address,
        token: Address,
        total_amount: i128,
        proofbook_contract: Address,
        auditors: Vec<Address>,
        required_witnesses: u32,
    ) -> Result<u32, VaultError> {
        donor.require_auth();

        if total_amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        if required_witnesses == 0 || required_witnesses > auditors.len() {
            return Err(VaultError::InvalidQuorum);
        }

        let grant_id: u32 = env
            .storage()
            .persistent()
            .get(&DataKey::NextGrantId)
            .unwrap_or(1);

        let token_client = token::Client::new(&env, &token);
        token_client.transfer(&donor, &env.current_contract_address(), &total_amount);

        let grant = Grant {
            id: grant_id,
            donor: donor.clone(),
            recipient_org,
            token,
            total_amount,
            released_amount: 0,
            proofbook_contract,
            auditors,
            required_witnesses,
            last_checkpoint_id: 0,
            cancelled: false,
        };

        let grant_key = DataKey::Grant(grant_id);
        env.storage().persistent().set(&grant_key, &grant);
        env.storage()
            .persistent()
            .set(&DataKey::NextGrantId, &(grant_id + 1));

        Self::bump(&env, &grant_key);
        Self::bump(&env, &DataKey::NextGrantId);

        env.events()
            .publish((symbol_short!("g_create"), grant_id), donor);
        Ok(grant_id)
    }

    /// Releases a grant milestone to `recipient_org` once the Proofbook contract
    /// confirms:
    /// 1. `checkpoint_id` is strictly greater than the last checkpoint used for this grant.
    /// 2. At least `grant.required_witnesses` distinct auditors in `grant.auditors`
    ///    have witnessed `checkpoint_id`.
    /// 3. The supplied `leaf` + PB1 Merkle `proof` resolves to `checkpoint_id`'s anchored root.
    pub fn release_milestone(
        env: Env,
        grant_id: u32,
        milestone_id: u32,
        amount: i128,
        checkpoint_id: u32,
        leaf: BytesN<32>,
        proof: Vec<ProofStep>,
    ) -> Result<(), VaultError> {
        let grant_key = DataKey::Grant(grant_id);
        let mut grant: Grant = env
            .storage()
            .persistent()
            .get(&grant_key)
            .ok_or(VaultError::GrantNotFound)?;

        if grant.cancelled {
            return Err(VaultError::GrantCancelled);
        }
        if amount <= 0 || grant.released_amount + amount > grant.total_amount {
            return Err(VaultError::InvalidAmount);
        }

        let m_key = DataKey::MilestoneReleased(grant_id, milestone_id);
        if env.storage().persistent().get(&m_key).unwrap_or(false) {
            return Err(VaultError::AlreadyReleased);
        }
        if checkpoint_id <= grant.last_checkpoint_id {
            return Err(VaultError::CheckpointReused);
        }

        // Cross-contract verification against Proofbook
        let pb = ProofbookClient::new(&env, &grant.proofbook_contract);
        let witness_count = pb.count_witnesses(&grant.recipient_org, &checkpoint_id, &grant.auditors);
        if witness_count < grant.required_witnesses {
            return Err(VaultError::InsufficientWitnesses);
        }

        let included = pb.verify_leaf_inclusion(&grant.recipient_org, &checkpoint_id, &leaf, &proof);
        if !included {
            return Err(VaultError::InvalidInclusionProof);
        }

        // Update state before transfer
        grant.released_amount += amount;
        grant.last_checkpoint_id = checkpoint_id;
        env.storage().persistent().set(&grant_key, &grant);
        env.storage().persistent().set(&m_key, &true);
        Self::bump(&env, &grant_key);
        Self::bump(&env, &m_key);

        let token_client = token::Client::new(&env, &grant.token);
        token_client.transfer(&env.current_contract_address(), &grant.recipient_org, &amount);

        env.events()
            .publish((symbol_short!("g_rel"), grant_id, milestone_id), amount);
        Ok(())
    }

    /// Allows the donor to cancel the grant and reclaim any unreleased funds.
    pub fn cancel_and_refund(env: Env, grant_id: u32) -> Result<i128, VaultError> {
        let grant_key = DataKey::Grant(grant_id);
        let mut grant: Grant = env
            .storage()
            .persistent()
            .get(&grant_key)
            .ok_or(VaultError::GrantNotFound)?;

        grant.donor.require_auth();
        if grant.cancelled {
            return Err(VaultError::GrantCancelled);
        }

        let remaining = grant.total_amount - grant.released_amount;
        grant.cancelled = true;
        env.storage().persistent().set(&grant_key, &grant);
        Self::bump(&env, &grant_key);

        if remaining > 0 {
            let token_client = token::Client::new(&env, &grant.token);
            token_client.transfer(&env.current_contract_address(), &grant.donor, &remaining);
        }

        env.events()
            .publish((symbol_short!("g_cancel"), grant_id), remaining);
        Ok(remaining)
    }

    pub fn get_grant(env: Env, grant_id: u32) -> Result<Grant, VaultError> {
        env.storage()
            .persistent()
            .get(&DataKey::Grant(grant_id))
            .ok_or(VaultError::GrantNotFound)
    }

    pub fn is_milestone_released(env: Env, grant_id: u32, milestone_id: u32) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::MilestoneReleased(grant_id, milestone_id))
            .unwrap_or(false)
    }

    fn bump(env: &Env, key: &DataKey) {
        env.storage()
            .persistent()
            .extend_ttl(key, TTL_THRESHOLD, TTL_EXTEND_TO);
        env.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }
}

#[cfg(test)]
mod test;
