#![no_std]
use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, Address, Bytes, BytesN,
    Env, Vec,
};

const DOMAIN_INTERNAL_NODE: u8 = 0x01;

const TTL_THRESHOLD: u32 = 518_400; // ~30 days at ~5s ledgers
const TTL_EXTEND_TO: u32 = 3_110_400; // ~180 days; clamp to network max

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    OrgAlreadyRegistered = 1,
    OrgNotRegistered = 2,
    CountDecreased = 3,
    PeriodRegression = 4,
    CheckpointNotFound = 5,
    AuditorNotAuthorized = 6,
    RootMismatch = 7,
    AlreadyWitnessed = 8,
    InvalidRoot = 9,
    WitnessNotFound = 10,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofStep {
    /// True if `hash` is on the left: `SHA256(0x01 || hash || current)`.
    /// False if `hash` is on the right: `SHA256(0x01 || current || hash)`.
    pub is_left: bool,
    pub hash: BytesN<32>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    pub id: u32,
    pub root: BytesN<32>,
    pub prev_root: BytesN<32>,
    pub record_count: u64, // cumulative total records anchored to date
    pub period_start: u64,
    pub period_end: u64,
    pub ledger: u32,
    pub timestamp: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Org(Address),
    Latest(Address), // latest checkpoint id
    Checkpoint(Address, u32),
    Auditor(Address, Address),      // (org, auditor) -> bool
    Witness(Address, u32, Address), // (org, checkpoint, auditor) -> ledger seq
}

#[contract]
pub struct Proofbook;

#[contractimpl]
impl Proofbook {
    pub fn register_org(env: Env, org: Address) -> Result<(), Error> {
        org.require_auth();
        let key = DataKey::Org(org.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::OrgAlreadyRegistered);
        }
        env.storage().persistent().set(&key, &true);
        Self::bump(&env, &key);
        env.events().publish((symbol_short!("org_reg"), org), ());
        Ok(())
    }

    pub fn anchor_checkpoint(
        env: Env,
        org: Address,
        root: BytesN<32>,
        record_count: u64,
        period_start: u64,
        period_end: u64,
    ) -> Result<u32, Error> {
        org.require_auth();
        let org_key = DataKey::Org(org.clone());
        if !env.storage().persistent().has(&org_key) {
            return Err(Error::OrgNotRegistered);
        }
        if root == BytesN::from_array(&env, &[0u8; 32]) {
            return Err(Error::InvalidRoot);
        }
        if record_count == 0 {
            return Err(Error::CountDecreased);
        }
        if period_end < period_start {
            return Err(Error::PeriodRegression);
        }

        let latest_key = DataKey::Latest(org.clone());
        let (id, prev_root) = match env.storage().persistent().get::<_, u32>(&latest_key) {
            Some(last_id) => {
                let prev: Checkpoint = env
                    .storage()
                    .persistent()
                    .get(&DataKey::Checkpoint(org.clone(), last_id))
                    .ok_or(Error::CheckpointNotFound)?;
                if record_count <= prev.record_count {
                    return Err(Error::CountDecreased);
                }
                if period_start < prev.period_end {
                    return Err(Error::PeriodRegression);
                }
                let next_id = last_id.checked_add(1).ok_or(Error::CheckpointNotFound)?;
                (next_id, prev.root)
            }
            None => (1, BytesN::from_array(&env, &[0u8; 32])),
        };

        let cp = Checkpoint {
            id,
            root: root.clone(),
            prev_root,
            record_count,
            period_start,
            period_end,
            ledger: env.ledger().sequence(),
            timestamp: env.ledger().timestamp(),
        };

        let cp_key = DataKey::Checkpoint(org.clone(), id);
        env.storage().persistent().set(&cp_key, &cp);
        env.storage().persistent().set(&latest_key, &id);

        Self::bump(&env, &org_key);
        Self::bump(&env, &cp_key);
        Self::bump(&env, &latest_key);

        env.events()
            .publish((symbol_short!("anchor"), org, id), root);
        Ok(id)
    }

    pub fn authorize_auditor(env: Env, org: Address, auditor: Address) -> Result<(), Error> {
        org.require_auth();
        let org_key = DataKey::Org(org.clone());
        if !env.storage().persistent().has(&org_key) {
            return Err(Error::OrgNotRegistered);
        }
        let key = DataKey::Auditor(org.clone(), auditor.clone());
        env.storage().persistent().set(&key, &true);
        Self::bump(&env, &org_key);
        Self::bump(&env, &key);
        env.events()
            .publish((symbol_short!("aud_auth"), org), auditor);
        Ok(())
    }

    pub fn revoke_auditor(env: Env, org: Address, auditor: Address) -> Result<(), Error> {
        org.require_auth();
        let org_key = DataKey::Org(org.clone());
        if !env.storage().persistent().has(&org_key) {
            return Err(Error::OrgNotRegistered);
        }
        let key = DataKey::Auditor(org.clone(), auditor.clone());
        let authorized: bool = env.storage().persistent().get(&key).unwrap_or(false);
        if !authorized {
            return Err(Error::AuditorNotAuthorized);
        }
        env.storage().persistent().set(&key, &false);
        Self::bump(&env, &org_key);
        Self::bump(&env, &key);
        env.events()
            .publish((symbol_short!("aud_rev"), org), auditor);
        Ok(())
    }

    pub fn witness_checkpoint(
        env: Env,
        org: Address,
        checkpoint_id: u32,
        auditor: Address,
        root_seen: BytesN<32>,
    ) -> Result<(), Error> {
        auditor.require_auth();
        let authorized: bool = env
            .storage()
            .persistent()
            .get(&DataKey::Auditor(org.clone(), auditor.clone()))
            .unwrap_or(false);
        if !authorized {
            return Err(Error::AuditorNotAuthorized);
        }
        let cp_key = DataKey::Checkpoint(org.clone(), checkpoint_id);
        let cp: Checkpoint = env
            .storage()
            .persistent()
            .get(&cp_key)
            .ok_or(Error::CheckpointNotFound)?;
        if cp.root != root_seen {
            return Err(Error::RootMismatch);
        }
        let wkey = DataKey::Witness(org.clone(), checkpoint_id, auditor.clone());
        if env.storage().persistent().has(&wkey) {
            return Err(Error::AlreadyWitnessed);
        }
        env.storage()
            .persistent()
            .set(&wkey, &env.ledger().sequence());
        Self::bump(&env, &wkey);
        Self::bump(&env, &cp_key);
        env.events()
            .publish((symbol_short!("witness"), org, checkpoint_id), auditor);
        Ok(())
    }

    pub fn get_checkpoint(env: Env, org: Address, id: u32) -> Result<Checkpoint, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Checkpoint(org, id))
            .ok_or(Error::CheckpointNotFound)
    }

    pub fn latest_checkpoint(env: Env, org: Address) -> Result<Checkpoint, Error> {
        let latest_key = DataKey::Latest(org.clone());
        let last_id: u32 = env
            .storage()
            .persistent()
            .get(&latest_key)
            .ok_or(Error::CheckpointNotFound)?;
        Self::get_checkpoint(env, org, last_id)
    }

    pub fn is_witnessed_by(env: Env, org: Address, id: u32, auditor: Address) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::Witness(org, id, auditor))
    }

    pub fn get_witness_ledger(env: Env, org: Address, id: u32, auditor: Address) -> Option<u32> {
        env.storage()
            .persistent()
            .get(&DataKey::Witness(org, id, auditor))
    }

    pub fn is_org_registered(env: Env, org: Address) -> bool {
        env.storage().persistent().has(&DataKey::Org(org))
    }

    pub fn is_authorized_auditor(env: Env, org: Address, auditor: Address) -> bool {
        env.storage()
            .persistent()
            .get(&DataKey::Auditor(org, auditor))
            .unwrap_or(false)
    }

    pub fn checkpoint_count(env: Env, org: Address) -> u32 {
        env.storage()
            .persistent()
            .get(&DataKey::Latest(org))
            .unwrap_or(0)
    }

    /// Verifies PB1 Merkle inclusion proof on-chain against an anchored checkpoint root.
    ///
    /// Computes internal nodes using `SHA256(0x01 || left || right)` and compares the
    /// resulting root against the stored checkpoint root.
    pub fn verify_leaf_inclusion(
        env: Env,
        org: Address,
        checkpoint_id: u32,
        leaf: BytesN<32>,
        proof: Vec<ProofStep>,
    ) -> Result<bool, Error> {
        let cp = Self::get_checkpoint(env.clone(), org, checkpoint_id)?;
        let mut current = leaf;

        for step in proof.iter() {
            let mut payload = Bytes::new(&env);
            payload.push_back(DOMAIN_INTERNAL_NODE);
            if step.is_left {
                payload.extend_from_array(&step.hash.to_array());
                payload.extend_from_array(&current.to_array());
            } else {
                payload.extend_from_array(&current.to_array());
                payload.extend_from_array(&step.hash.to_array());
            }
            current = env.crypto().sha256(&payload).into();
        }

        Ok(current == cp.root)
    }

    /// Counts how many distinct auditors from `auditors` have witnessed `checkpoint_id`.
    /// Enables downstream Soroban contracts (treasuries, escrows, grant vaults) to
    /// enforce K-of-N auditor quorum gates on-chain.
    pub fn count_witnesses(
        env: Env,
        org: Address,
        checkpoint_id: u32,
        auditors: Vec<Address>,
    ) -> u32 {
        let mut count: u32 = 0;
        let mut seen: Vec<Address> = Vec::new(&env);
        for auditor in auditors.iter() {
            if seen.contains(&auditor) {
                continue;
            }
            seen.push_back(auditor.clone());
            if env
                .storage()
                .persistent()
                .has(&DataKey::Witness(org.clone(), checkpoint_id, auditor))
            {
                count += 1;
            }
        }
        count
    }

    pub fn extend_auditor_ttl(env: Env, org: Address, auditor: Address) -> Result<(), Error> {
        let key = DataKey::Auditor(org.clone(), auditor);
        let authorized: bool = env.storage().persistent().get(&key).unwrap_or(false);
        if !authorized {
            return Err(Error::AuditorNotAuthorized);
        }
        Self::bump(&env, &key);
        let org_key = DataKey::Org(org);
        if env.storage().persistent().has(&org_key) {
            Self::bump(&env, &org_key);
        }
        Ok(())
    }

    pub fn extend_witness_ttl(
        env: Env,
        org: Address,
        id: u32,
        auditor: Address,
    ) -> Result<(), Error> {
        let wkey = DataKey::Witness(org.clone(), id, auditor);
        if !env.storage().persistent().has(&wkey) {
            return Err(Error::WitnessNotFound);
        }
        Self::bump(&env, &wkey);
        let cp_key = DataKey::Checkpoint(org, id);
        if env.storage().persistent().has(&cp_key) {
            Self::bump(&env, &cp_key);
        }
        Ok(())
    }

    pub fn extend_checkpoint_ttl(env: Env, org: Address, id: u32) -> Result<(), Error> {
        let cp_key = DataKey::Checkpoint(org.clone(), id);
        if !env.storage().persistent().has(&cp_key) {
            return Err(Error::CheckpointNotFound);
        }
        let org_key = DataKey::Org(org.clone());
        if env.storage().persistent().has(&org_key) {
            Self::bump(&env, &org_key);
        }
        let latest_key = DataKey::Latest(org);
        if env.storage().persistent().has(&latest_key) {
            Self::bump(&env, &latest_key);
        }
        Self::bump(&env, &cp_key);
        Ok(())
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
