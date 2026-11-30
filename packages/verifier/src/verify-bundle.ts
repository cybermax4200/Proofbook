import {
  commitField,
  computeFieldRoot,
  computeRecordLeafHex,
  decodePublicKey,
  verifyMerkleProof,
  verifySignature,
  hashInternalNode,
} from '@proofbook/crypto';
import type {
  ProofBundle,
  VerificationReport,
  VerificationStep,
  ApproverSignatureInfo,
  CheckpointChainEntry,
  ChainLinkResult,
  ChainVerificationReport,
} from './types.js';

const HEX_32_RE = /^(0x)?[0-9a-fA-F]{64}$/;

function parseHex32(hex: string, label: string): Uint8Array {
  if (typeof hex !== 'string' || !HEX_32_RE.test(hex)) {
    throw new Error(`${label} must be a 64-character hex string`);
  }
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  return Buffer.from(clean, 'hex');
}

/**
 * Recomputes the Merkle root from a leaf and an inclusion proof path.
 */
export function evaluateMerklePath(
  leafHex: string,
  path: Array<{ side: 'left' | 'right'; hash: string }>
): string {
  let current = Buffer.from(parseHex32(leafHex, 'Merkle leaf'));

  for (let i = 0; i < path.length; i++) {
    const step = path[i];
    if (!step || (step.side !== 'left' && step.side !== 'right')) {
      throw new Error(`Invalid Merkle path step side at index ${i}: "${(step as any)?.side}"`);
    }
    const sibling = Buffer.from(parseHex32(step.hash, `Merkle path sibling at index ${i}`));
    if (step.side === 'left') {
      current = Buffer.from(hashInternalNode(sibling, current));
    } else {
      current = Buffer.from(hashInternalNode(current, sibling));
    }
  }

  return current.toString('hex');
}

/**
 * Performs standalone, zero-network verification of a Proofbook PB1 bundle.
 */
export function verifyBundleOffline(bundle: ProofBundle): VerificationReport {
  const steps: VerificationStep[] = [];
  const errors: string[] = [];

  // 1. PB1 Specification & Header Check
  if (!bundle || bundle.version !== 'PB1') {
    const msg = `Unsupported or missing format version: "${bundle?.version}" (expected "PB1")`;
    errors.push(msg);
    steps.push({ name: 'Format Version', passed: false, message: msg });
  } else {
    steps.push({ name: 'Format Version', passed: true, message: 'Format PB1 valid' });
  }

  const record = bundle.record;
  if (!record || !record.record_id || !record.created_at || !record.author) {
    const msg = 'Malformed bundle record: missing record_id, created_at, or author';
    errors.push(msg);
    steps.push({ name: 'Record Header', passed: false, message: msg });
  } else {
    steps.push({
      name: 'Record Header',
      passed: true,
      message: `Record ${record.record_id} header valid`,
    });
  }

  // 2. Field Commitments & Field Root
  let recomputedFieldRoot = '';
  const disclosedFields = record?.disclosed_fields || {};
  const salts = record?.salts || {};
  const fieldProofs = record?.field_proofs;
  const fieldNames = Object.keys(disclosedFields);

  if (fieldNames.length === 0) {
    const msg = 'Bundle contains zero disclosed fields';
    errors.push(msg);
    steps.push({ name: 'Field Commitments', passed: false, message: msg });
  } else {
    let allCommitmentsValid = true;
    const isSelectiveDisclosure = Boolean(fieldProofs && Object.keys(fieldProofs).length > 0);

    // Check individual commitments
    for (const name of fieldNames) {
      const val = disclosedFields[name];
      const salt = salts[name];
      if (!salt) {
        const msg = `Missing salt for disclosed field: "${name}"`;
        errors.push(msg);
        allCommitmentsValid = false;
        continue;
      }

      try {
        const commitment = commitField(name, val, salt);

        if (isSelectiveDisclosure) {
          const fieldProof = fieldProofs?.[name];
          if (!fieldProof || !Array.isArray(fieldProof)) {
            const msg = `Missing Merkle inclusion proof for disclosed field "${name}" in selective disclosure bundle`;
            errors.push(msg);
            allCommitmentsValid = false;
          } else if (!record.field_root) {
            const msg = `Field proof provided for "${name}" but record.field_root is missing`;
            errors.push(msg);
            allCommitmentsValid = false;
          } else {
            const proofValid = verifyMerkleProof(commitment, fieldProof, record.field_root);
            if (!proofValid) {
              const msg = `Merkle proof verification failed for field "${name}" against field root`;
              errors.push(msg);
              allCommitmentsValid = false;
            }
          }
        }
      } catch (err: any) {
        const msg = `Error computing commitment for field "${name}": ${err.message}`;
        errors.push(msg);
        allCommitmentsValid = false;
      }
    }

    // Determine field root
    const normalizedExpectedFieldRoot = record.field_root
      ? record.field_root.replace(/^0x/i, '').toLowerCase()
      : '';

    if (isSelectiveDisclosure) {
      // Selective disclosure with field proofs
      if (!record.field_root) {
        const msg = 'Selective disclosure bundle is missing record.field_root';
        errors.push(msg);
        allCommitmentsValid = false;
      } else if (!HEX_32_RE.test(record.field_root)) {
        const msg = 'Selective disclosure bundle has invalid record.field_root (must be 64-character hex)';
        errors.push(msg);
        allCommitmentsValid = false;
      }
      recomputedFieldRoot = allCommitmentsValid ? normalizedExpectedFieldRoot : '';
      steps.push({
        name: 'Field Commitments (Selective Disclosure)',
        passed: allCommitmentsValid && Boolean(recomputedFieldRoot),
        message: allCommitmentsValid
          ? `Verified ${fieldNames.length} disclosed field(s) against field root`
          : 'Field commitment verification failed',
      });
    } else {
      // Full disclosure: recompute entire field root
      try {
        const computed = computeFieldRoot(disclosedFields, salts);
        recomputedFieldRoot = computed.rootHex;

        if (normalizedExpectedFieldRoot && normalizedExpectedFieldRoot !== recomputedFieldRoot.toLowerCase()) {
          const msg = `Computed field root (${recomputedFieldRoot}) does not match expected record.field_root (${record.field_root})`;
          errors.push(msg);
          steps.push({ name: 'Field Root Match', passed: false, message: msg });
        } else {
          steps.push({
            name: 'Field Root',
            passed: allCommitmentsValid,
            message: `Field root recomputed: ${recomputedFieldRoot.slice(0, 16)}...`,
          });
        }
      } catch (err: any) {
        const msg = `Failed to compute field root: ${err.message}`;
        errors.push(msg);
        steps.push({ name: 'Field Root', passed: false, message: msg });
      }
    }
  }

  // 3. Recompute Record Leaf
  let recomputedLeaf = '';
  if (record && recomputedFieldRoot) {
    try {
      recomputedLeaf = computeRecordLeafHex({
        recordId: record.record_id,
        author: record.author,
        createdAt: record.created_at,
        fieldRoot: recomputedFieldRoot,
      });

      steps.push({
        name: 'Record Leaf',
        passed: true,
        message: `Recomputed leaf: ${recomputedLeaf.slice(0, 16)}...`,
      });
    } catch (err: any) {
      const msg = `Failed to recompute record leaf: ${err.message}`;
      errors.push(msg);
      steps.push({ name: 'Record Leaf', passed: false, message: msg });
    }
  }

  // 4. Merkle Path to Expected Checkpoint Root
  let recomputedMerkleRoot = '';
  const rawExpectedRoot = bundle?.expected_root || '';
  const expectedRoot = rawExpectedRoot.replace(/^0x/i, '').toLowerCase();

  if (!Array.isArray(bundle?.merkle_path)) {
    const msg = 'Missing or invalid merkle_path in proof bundle';
    errors.push(msg);
    steps.push({ name: 'Merkle Path', passed: false, message: msg });
  } else if (!HEX_32_RE.test(rawExpectedRoot)) {
    const msg = 'Missing or invalid expected_root in proof bundle (must be 64-character hex)';
    errors.push(msg);
    steps.push({ name: 'Merkle Path', passed: false, message: msg });
  } else if (recomputedLeaf) {
    try {
      recomputedMerkleRoot = evaluateMerklePath(recomputedLeaf, bundle.merkle_path).toLowerCase();
      const pathValid = recomputedMerkleRoot === expectedRoot;

      if (!pathValid) {
        const msg = `Merkle path resulted in root ${recomputedMerkleRoot}, but expected ${expectedRoot}`;
        errors.push(msg);
        steps.push({ name: 'Merkle Path', passed: false, message: msg });
      } else {
        steps.push({
          name: 'Merkle Path',
          passed: true,
          message: `Merkle path to root OK (${bundle.merkle_path.length} steps)`,
        });
      }
    } catch (err: any) {
      const msg = `Error verifying Merkle path: ${err.message}`;
      errors.push(msg);
      steps.push({ name: 'Merkle Path', passed: false, message: msg });
    }
  }

  // 5. Signatures Check
  // 5a. Author Signature
  let authorVerified = false;
  if (recomputedLeaf && bundle.signatures?.author && record?.author) {
    try {
      authorVerified = verifySignature(bundle.signatures.author, recomputedLeaf, record.author);
      if (!authorVerified) {
        const msg = 'Author Ed25519 signature is INVALID for recomputed leaf';
        errors.push(msg);
        steps.push({ name: 'Author Signature', passed: false, message: msg });
      } else {
        steps.push({ name: 'Author Signature', passed: true, message: 'Author signature OK' });
      }
    } catch (err: any) {
      const msg = `Failed to verify author signature: ${err.message}`;
      errors.push(msg);
      steps.push({ name: 'Author Signature', passed: false, message: msg });
    }
  } else {
    const msg = 'Missing author signature or author public key';
    errors.push(msg);
    steps.push({ name: 'Author Signature', passed: false, message: msg });
  }

  // 5b. Checker / Approver Signatures
  let approverCountVerified = 0;
  const approvers = bundle.signatures?.approvers || [];
  const approverTotal = approvers.length;

  if (approverTotal > 0 && recomputedLeaf) {
    let allApproversValid = true;
    let authorPubKeyHex = '';
    if (record?.author) {
      try {
        authorPubKeyHex = Buffer.from(decodePublicKey(record.author)).toString('hex');
      } catch {
        // Handled in author check
      }
    }
    const seenApproverPubKeys = new Set<string>();

    for (let i = 0; i < approverTotal; i++) {
      const item = approvers[i];
      let pubKey: string | undefined;
      let sig: string | undefined;

      if (typeof item === 'object' && 'publicKey' in item && 'signature' in item) {
        pubKey = item.publicKey;
        sig = item.signature;
      } else if (typeof item === 'string') {
        if (item.includes(':')) {
          // Format: "pubkey:signature" or "ed25519:pubkey:signature"
          const parts = item.split(':');
          if (parts.length === 2) {
            pubKey = parts[0];
            sig = parts[1];
          } else if (parts.length === 3 && parts[0] === 'ed25519') {
            pubKey = parts[1];
            sig = parts[2];
          }
        } else if (record.approvers && record.approvers[i]) {
          pubKey = record.approvers[i];
          sig = item;
        }
      }

      if (!pubKey || !sig) {
        const msg = `Approver signature at index ${i} is missing matching public key`;
        errors.push(msg);
        allApproversValid = false;
        continue;
      }

      let normalizedApproverHex = '';
      try {
        normalizedApproverHex = Buffer.from(decodePublicKey(pubKey)).toString('hex');
      } catch (err: any) {
        const msg = `Approver public key at index ${i} is invalid: ${err.message}`;
        errors.push(msg);
        allApproversValid = false;
        continue;
      }

      if (authorPubKeyHex && normalizedApproverHex === authorPubKeyHex) {
        const msg = `Maker-Checker separation violation: approver (${pubKey.slice(0, 10)}...) cannot be the record author`;
        errors.push(msg);
        allApproversValid = false;
        continue;
      }

      if (seenApproverPubKeys.has(normalizedApproverHex)) {
        const msg = `Duplicate approver signature from public key (${pubKey.slice(0, 10)}...)`;
        errors.push(msg);
        allApproversValid = false;
        continue;
      }
      seenApproverPubKeys.add(normalizedApproverHex);

      const valid = verifySignature(sig, recomputedLeaf, pubKey);
      if (valid) {
        approverCountVerified++;
      } else {
        const msg = `Approver signature ${i + 1} (${pubKey.slice(0, 10)}...) is INVALID`;
        errors.push(msg);
        allApproversValid = false;
      }
    }

    steps.push({
      name: 'Approver Signatures',
      passed: allApproversValid && approverCountVerified === approverTotal,
      message: `Approver signatures OK (${approverCountVerified} of ${approverTotal} verified)`,
    });
  }

  const valid = errors.length === 0;

  return {
    valid,
    version: bundle.version || 'unknown',
    recordId: record?.record_id || 'unknown',
    recomputedFieldRoot,
    recomputedLeaf,
    recomputedMerkleRoot,
    expectedRoot,
    authorVerified,
    approverCountVerified,
    approverTotal,
    steps,
    errors,
  };
}

function parsePeriodTimestamp(val: number | bigint | string): bigint | null {
  if (typeof val === 'bigint') {
    return val;
  }
  if (typeof val === 'number') {
    return Number.isFinite(val) ? BigInt(Math.trunc(val)) : null;
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (/^-?\d+$/.test(trimmed)) {
      return BigInt(trimmed);
    }
    const ms = Date.parse(trimmed);
    if (!Number.isNaN(ms)) {
      return BigInt(Math.floor(ms / 1000));
    }
  }
  return null;
}

/**
 * Verifies hash-chain continuity, monotonic record counts, and monotonic time periods
 * across an ordered list of anchored checkpoints.
 */
export function verifyCheckpointChain(
  checkpoints: CheckpointChainEntry[]
): ChainVerificationReport {
  if (!Array.isArray(checkpoints) || checkpoints.length === 0) {
    return {
      valid: false,
      totalCheckpoints: 0,
      genesisAnchored: false,
      latestRoot: '',
      links: [],
      errors: ['Checkpoint chain is empty'],
    };
  }

  const sorted = [...checkpoints].sort((a, b) => a.id - b.id);
  const errors: string[] = [];
  const links: ChainLinkResult[] = [];
  const zeroRoot = '00'.repeat(32);

  let genesisAnchored = false;

  for (let i = 0; i < sorted.length; i++) {
    const cp = sorted[i];
    const rootNorm = (cp.root || '').replace(/^0x/i, '').toLowerCase();
    const prevRootNorm = (cp.prevRoot || '').replace(/^0x/i, '').toLowerCase();
    const recordCount = BigInt(cp.recordCount);
    const periodStart = parsePeriodTimestamp(cp.periodStart);
    const periodEnd = parsePeriodTimestamp(cp.periodEnd);

    let prevRootMatches = true;
    let countMonotonic = true;
    let periodMonotonic =
      periodStart !== null && periodEnd !== null && periodEnd >= periodStart;
    const linkErrors: string[] = [];

    if (!HEX_32_RE.test(cp.root || '')) {
      prevRootMatches = false;
      linkErrors.push(`Checkpoint #${cp.id} has invalid root`);
    } else if (rootNorm === zeroRoot) {
      prevRootMatches = false;
      linkErrors.push(`Checkpoint #${cp.id} root cannot be 32 zero bytes`);
    }

    if (periodStart === null || periodEnd === null) {
      periodMonotonic = false;
      linkErrors.push(`Checkpoint #${cp.id} has invalid periodStart or periodEnd timestamp`);
    }

    if (i === 0) {
      if (cp.id !== 1) {
        prevRootMatches = false;
        linkErrors.push(`Genesis checkpoint must have id 1, got ${cp.id}`);
      } else if (prevRootNorm !== zeroRoot) {
        prevRootMatches = false;
        linkErrors.push(`Genesis checkpoint #1 prevRoot must be 32 zero bytes`);
      } else {
        genesisAnchored = true;
      }
      if (recordCount <= 0n) {
        countMonotonic = false;
        linkErrors.push(`Genesis checkpoint #1 recordCount must be positive`);
      }
      if (periodStart !== null && periodEnd !== null && !periodMonotonic) {
        linkErrors.push(`Checkpoint #${cp.id} periodEnd (${periodEnd}) < periodStart (${periodStart})`);
      }
    } else {
      const prev = sorted[i - 1];
      const expectedPrevRoot = (prev.root || '').replace(/^0x/i, '').toLowerCase();
      if (cp.id !== prev.id + 1) {
        prevRootMatches = false;
        linkErrors.push(`Checkpoint ID gap: expected #${prev.id + 1}, got #${cp.id}`);
      }
      if (prevRootNorm !== expectedPrevRoot) {
        prevRootMatches = false;
        linkErrors.push(
          `Chain discontinuity at checkpoint #${cp.id}: prevRoot (${prevRootNorm}) !== checkpoint #${prev.id} root (${expectedPrevRoot})`
        );
      }
      if (recordCount <= BigInt(prev.recordCount)) {
        countMonotonic = false;
        linkErrors.push(
          `Record count regression at checkpoint #${cp.id}: ${recordCount} <= ${prev.recordCount}`
        );
      }
      const prevPeriodEnd = parsePeriodTimestamp(prev.periodEnd);
      if (
        periodStart === null ||
        periodEnd === null ||
        prevPeriodEnd === null ||
        !periodMonotonic ||
        periodStart < prevPeriodEnd
      ) {
        periodMonotonic = false;
        linkErrors.push(
          `Period regression at checkpoint #${cp.id}: [${cp.periodStart}, ${cp.periodEnd}] vs prev end ${prev.periodEnd}`
        );
      }
    }

    if (linkErrors.length > 0) {
      errors.push(...linkErrors);
    }

    links.push({
      checkpointId: cp.id,
      prevRootMatches,
      countMonotonic,
      periodMonotonic,
      valid: linkErrors.length === 0,
      error: linkErrors.length > 0 ? linkErrors.join('; ') : undefined,
    });
  }

  const latest = sorted[sorted.length - 1];
  return {
    valid: errors.length === 0,
    totalCheckpoints: sorted.length,
    genesisAnchored,
    latestRoot: (latest.root || '').replace(/^0x/i, '').toLowerCase(),
    links,
    errors,
  };
}
