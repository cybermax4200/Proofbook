import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  createDatabase,
  DatabaseHandle,
  orgs,
  users,
  userKeys,
  records,
  checkpointWitnesses,
} from '@proofbook/api';
import { computeRecordLeafHex, generateEd25519Keypair } from '@proofbook/crypto';
import { MockSorobanAnchorClient } from '../src/soroban.js';
import { CheckpointWorker } from '../src/worker.js';

describe('CheckpointWorker Multi-Org & Interval Runner', () => {
  let dbHandle: DatabaseHandle;
  let mockAnchor: MockSorobanAnchorClient;
  let worker: CheckpointWorker;
  let orgAId: string;
  let orgBId: string;
  let keyPair: ReturnType<typeof generateEd25519Keypair>;
  let keyId: string;

  beforeEach(async () => {
    dbHandle = await createDatabase();
    mockAnchor = new MockSorobanAnchorClient();

    worker = new CheckpointWorker({
      db: dbHandle.db,
      dbHandle,
      anchorClient: mockAnchor,
    });

    const userId = 'usr_' + crypto.randomUUID().replace(/-/g, '');
    keyPair = generateEd25519Keypair();
    keyId = 'key_' + crypto.randomUUID().replace(/-/g, '');

    await dbHandle.db.insert(users).values({
      id: userId,
      email: `${userId}@example.com`,
      passwordHash: 'dummy_hash',
    });

    await dbHandle.db.insert(userKeys).values({
      id: keyId,
      userId,
      publicKey: keyPair.publicKeyHex,
    });

    orgAId = 'org_a_' + crypto.randomUUID().replace(/-/g, '');
    orgBId = 'org_b_' + crypto.randomUUID().replace(/-/g, '');

    await dbHandle.db.insert(orgs).values([
      { id: orgAId, name: 'Org Alpha' },
      { id: orgBId, name: 'Org Beta' },
    ]);
  });

  afterEach(async () => {
    await worker.close();
  });

  async function addApprovedRecord(orgId: string, seqNo: number) {
    const recordId = 'rec_' + crypto.randomUUID().replace(/-/g, '');
    const createdAt = new Date().toISOString();
    const leafHash = computeRecordLeafHex({
      recordId,
      createdAt,
      author: keyPair.publicKeyHex,
      fieldRoot: crypto.randomBytes(32).toString('hex'),
    });

    await dbHandle.db.insert(records).values({
      id: recordId,
      orgId,
      type: 'evidence',
      authorKeyId: keyId,
      status: 'approved',
      leafHash,
      fieldRoot: '00'.repeat(32),
      ciphertextRef: `storage://${recordId}`,
      seqNo,
      createdAt,
      approvedAt: new Date(),
    });
  }

  test('processAllOrgs anchors checkpoints across multiple orgs independently', async () => {
    // Add 2 records to Org A, 3 records to Org B
    await addApprovedRecord(orgAId, 1);
    await addApprovedRecord(orgAId, 2);

    await addApprovedRecord(orgBId, 1);
    await addApprovedRecord(orgBId, 2);
    await addApprovedRecord(orgBId, 3);

    const results = await worker.processAllOrgs();
    assert.equal(results.length, 2);

    const resA = results.find((r) => r.orgId === orgAId);
    const resB = results.find((r) => r.orgId === orgBId);

    assert.ok(resA);
    assert.equal(resA.recordsCount, 2);
    assert.equal(resA.recordCount, 2);
    assert.equal(resA.onchainId, 1);

    assert.ok(resB);
    assert.equal(resB.recordsCount, 3);
    assert.equal(resB.recordCount, 3);
    assert.equal(resB.onchainId, 1);

    // Running again without new approved records yields empty results
    const secondRun = await worker.processAllOrgs();
    assert.equal(secondRun.length, 0);

    // Status metrics
    const status = worker.getStatus();
    assert.equal(status.totalAnchored, 2);
    assert.ok(status.lastRunAt);
  });

  test('interval runner starts and stops cleanly', async () => {
    worker.startInterval(10);
    assert.equal(worker.getStatus().active, true);

    worker.stopInterval();
    assert.equal(worker.getStatus().active, false);
  });

  test('extendTtlForActiveOrgs extends TTL for all anchored checkpoints and witnesses', async () => {
    await addApprovedRecord(orgAId, 1);
    const first = await worker.processAllOrgs();
    assert.equal(first.length, 1);

    await addApprovedRecord(orgAId, 2);
    const second = await worker.processAllOrgs();
    assert.equal(second.length, 1);

    const auditorAddress = 'GBHTYTJUH6BFBVER5OHDLLYYW4KOYH6J6L7WZVIAWH74H7FSOQCEZHI5';
    await dbHandle.db.insert(checkpointWitnesses).values({
      id: 'wit_' + crypto.randomUUID().replace(/-/g, ''),
      checkpointId: first[0].checkpointId,
      auditorAddress,
      txHash: 'tx_wit_1',
      ledger: 1000010,
    });

    const extended = await worker.extendTtlForActiveOrgs();
    assert.equal(extended, 3);
    assert.equal(mockAnchor.extendedTtls.length, 2);
    assert.equal(mockAnchor.extendedTtls[0].checkpointId, 1);
    assert.equal(mockAnchor.extendedTtls[1].checkpointId, 2);
    assert.equal(mockAnchor.extendedWitnessTtls.length, 1);
    assert.equal(mockAnchor.extendedWitnessTtls[0].checkpointId, 1);
    assert.equal(mockAnchor.extendedWitnessTtls[0].auditorAddress, auditorAddress);
    assert.ok(worker.getStatus().lastTtlExtendAt);
  });

  test('tracks totalErrors and lastError when anchoring fails for an org', async () => {
    await addApprovedRecord(orgAId, 1);
    mockAnchor.anchorCheckpoint = async () => {
      throw new Error('Simulated Soroban RPC failure');
    };

    const results = await worker.processAllOrgs();
    assert.equal(results.length, 0);

    const status = worker.getStatus();
    assert.equal(status.totalErrors, 1);
    assert.match(status.lastError || '', /Simulated Soroban RPC failure/);
  });
});
