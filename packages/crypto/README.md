# `@proofbook/crypto`

Reference TypeScript implementation of the **Proofbook PB1** cryptographic format for tamper-evident, privacy-preserving audit trails anchored on Stellar / Soroban.

- **Domain separation:** `0x00` record leaf, `0x01` internal Merkle node, `0x02` salted field commitment.
- **Selective disclosure:** Per-field 32-byte CSPRNG salts and independent field Merkle proofs.
- **Odd-node promotion:** Trailing odd nodes are promoted unchanged (no duplicate-leaf ambiguity).
- **Stellar-compatible keys:** Pure Ed25519 signatures matching Stellar `G...` StrKey addresses.

## Usage

```ts
import {
  canonicalize,
  commitField,
  computeFieldRoot,
  buildMerkleTree,
  getMerkleProof,
  verifyMerkleProof,
} from '@proofbook/crypto';
```

See [`spec/FORMAT.md`](../../spec/FORMAT.md) for the complete byte-level specification and test vectors.

## License

MIT
