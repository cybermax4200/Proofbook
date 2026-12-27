# Proofbook in the Stellar Ecosystem

This document outlines how Proofbook evolves from a standalone evidence-anchoring application into **composable audit & compliance infrastructure for Stellar / Soroban**.

---

## 1. Composable Soroban Primitives

Rather than keeping Proofbook siloed as a single web app, the smart contracts expose minimal, composable verification primitives that any Soroban contract can call:

| Contract | Path | Testnet Contract ID | Role |
|---|---|---|---|
| **Proofbook** | `contracts/proofbook` | `CD3O2D4KOYHJJSVMB3IXATCQX5SR4FZCG4ATEA4HQK66PEEMX3Z2BHAH` | Anchors hash-linked PB1 Merkle roots, manages auditor authorization and witness attestations, verifies PB1 Merkle inclusion proofs on-chain (`verify_leaf_inclusion`), counts distinct auditor witnesses (`count_witnesses`), and exposes pluggable Noir/RISC Zero ZK verifier hooks (`verify_zk_statement`). |
| **GrantVault** | `contracts/grant-vault` | `CARBNSQNJ23TOB5AKOTPVFHTZINM55YE74AR7JAVVKNZ4I5ZUQ4FVWPP` | Reference audit-gated milestone escrow. Locks a Soroban token (e.g., USDC SAC) and releases each milestone **only** when Proofbook confirms both a K-of-N auditor witness quorum and a valid on-chain PB1 Merkle inclusion proof for a strictly newer checkpoint. |

```mermaid
flowchart LR
    D["Donor / SCF / DAO Treasury"] -->|"create_grant(token, auditors, quorum)"| GV["GrantVault Contract"]
    O["Recipient Org"] -->|"anchor_checkpoint(root, ...)"| PB["Proofbook Contract"]
    A["Independent Auditor(s)"] -->|"witness_checkpoint(org, cp, root_seen)"| PB
    O -->|"release_milestone(cp, leaf, proof)"| GV
    GV -->|"count_witnesses() + verify_leaf_inclusion()"| PB
    GV -->|"transfer(milestone_amount)"| O
```

### Integrating from Another Soroban Contract

Any treasury, escrow, or RWA contract can gate actions using two calls:

```rust
let witnesses = pb.count_witnesses(&org, &checkpoint_id, &trusted_auditors);
assert!(witnesses >= required_quorum);

let valid = pb.verify_leaf_inclusion(&org, &checkpoint_id, &leaf, &proof);
assert!(valid);
```

- **No oracle required:** Verification runs deterministically on Soroban's host SHA-256 against the anchored checkpoint root.
- **No duplicate-auditor spoofing:** `count_witnesses` deduplicates caller-supplied addresses.
- **No checkpoint replay in `GrantVault`:** Every milestone requires `checkpoint_id > grant.last_checkpoint_id`.
- **No sensitive data on-chain:** Only 32-byte commitments and witness metadata touch ledger state.

---

## 2. Target Ecosystem Use Cases

1. **Stellar Community Fund (SCF) & Ecosystem Grants** — Milestone-based payouts released automatically when grantees anchor expenditure/deliverable proofs and independent reviewers countersign on-chain.
2. **NGO & Humanitarian Disbursement Trails** — Pairs off-chain privacy (salted selective disclosure for beneficiary protection) with public verifiability for donors.
3. **DAO & Protocol Treasuries** — Enforce K-of-N auditor sign-off on operational spending checkpoints before streaming the next tranche.
4. **RWA / Invoice Verification** — Prove an underlying document existed and was co-signed at a specific ledger time without exposing private terms.

---

## 3. 2026 Stellar Ecosystem Integrations

### Pluggable ZK Selective Disclosure (`PB2` — Noir & RISC Zero)
`Proofbook` exposes `set_zk_verifier(org, verifier)` and `verify_zk_statement(org, checkpoint_id, proof, public_inputs)`. It enforces that `public_inputs[0] == checkpoint.root` before delegating to any Soroban-compatible Noir or RISC Zero verifier contract implementing:

```rust
fn verify(env: Env, proof: Bytes, public_inputs: Vec<BytesN<32>>) -> bool;
```

This lets organizations prove aggregate statements (e.g., *"total Q4 disbursements ≤ $50,000"*) without disclosing individual field values or salts.

### Smart Account Kit & Delegated Auth
Because `Proofbook` relies exclusively on `org.require_auth()`, organizations do not need raw `S...` keys in production. An org can be a **Soroban Smart Account** (via Smart Account Kit + passkeys + delegated auth) with scoped policies authorizing `anchor_checkpoint` while keeping treasury/admin authority protected by recovery signers.

### Varial & MetaMask Auditor Onboarding
The Auditor Workspace (`apps/web/src/app/auditor/page.tsx`) supports **Varial (formerly Freighter)** (`window.varialApi` / `window.freighterApi`) and **MetaMask (Stellar)** alongside embedded keypairs so external auditors can countersign checkpoints without installing a niche wallet.

### OpenZeppelin Contracts v0.8 & Stellar Registry
- Registry manifests are included at `contracts/proofbook/registry.json` and `contracts/grant-vault/registry.json` for publishing to **Stellar Registry**.
- For mainnet deployment, adopt **OpenZeppelin Contracts v0.8** patterns (multisig access control and timelocked upgradeability, or immutable deployment once audited) instead of hand-rolling governance primitives.

---

## 4. Publishable SDK Packages

- **`@proofbook/crypto`** — PB1 canonicalization, salted field commitments (`0x02`), record leaves (`0x00`), Merkle trees (`0x01`, odd-node promotion), and Ed25519 signatures.
- **`@proofbook/verifier`** — Stateless offline and Soroban RPC verification of proof bundles and checkpoint hash chains.

---

## 5. Mainnet & Audit Readiness Checklist

- [ ] **External security audit** of `contracts/proofbook`, `contracts/grant-vault`, and `spec/FORMAT.md` (PB1).
- [ ] **Upgradeability & governance policy:** Deploy mainnet contracts either immutable or behind a documented multisig with timelock.
- [ ] **Organization key recovery:** Document Stellar multisig setup (e.g., 2-of-3 signer weights) for production organizations.
- [ ] **TTL rent budget:** Measure mainnet persistent storage rent per org/year for checkpoints, witnesses, and active grants.
- [ ] **Pilot deployment:** Run a live pilot with at least one NGO, grant program, or cooperative before removing the draft label from `PB1`.
- [ ] **Publish packages to npm:** Publish `@proofbook/crypto`, `@proofbook/verifier`, and `proofbook-cli` from tagged releases.
