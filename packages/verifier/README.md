# `@proofbook/verifier`

Stateless, zero-server verification engine for **Proofbook PB1** proof bundles and **Stellar / Soroban** checkpoint anchors.

Use it to verify records, selective-disclosure field commitments, Ed25519 maker-checker signatures, checkpoint hash chains, and auditor witness attestations directly against Stellar Soroban RPC.

## Usage

```ts
import {
  verifyBundleOffline,
  verifyOnChainCheckpoint,
  verifyCheckpointChain,
} from '@proofbook/verifier';

const offline = verifyBundleOffline(bundle);
const onchain = await verifyOnChainCheckpoint(bundle, {
  rpcUrl: 'https://soroban-testnet.stellar.org',
});
```

## License

MIT
