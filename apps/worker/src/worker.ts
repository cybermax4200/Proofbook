import * as StellarSdk from '@stellar/stellar-sdk';
import { eq, asc } from 'drizzle-orm';
import {
  AppDatabase,
  DatabaseHandle,
  createDatabase,
  orgs,
  checkpoints,
  checkpointWitnesses,
} from '@proofbook/api';
import {
  SorobanAnchorClient,
  StellarSorobanAnchorClient,
  MockSorobanAnchorClient,
} from './soroban.js';
import {
  buildAndAnchorCheckpoint,
  CheckpointBuildResult,
} from './builder.js';
import { WorkerConfig, loadWorkerConfig } from './config.js';

export interface CheckpointWorkerOptions {
  config?: WorkerConfig;
  dbHandle?: DatabaseHandle;
  db?: AppDatabase;
  anchorClient?: SorobanAnchorClient;
  feePayerKeypair?: StellarSdk.Keypair;
  orgKeypairs?: Map<string, StellarSdk.Keypair>;
}

export interface WorkerStatus {
  active: boolean;
  intervalSeconds: number;
  lastRunAt: string | null;
  lastTtlExtendAt: string | null;
  totalAnchored: number;
  totalTtlsExtended: number;
  totalErrors: number;
  lastError: string | null;
  lastResults: CheckpointBuildResult[];
}

export class CheckpointWorker {
  public config: WorkerConfig;
  public db: AppDatabase;
  public dbHandle?: DatabaseHandle;
  public anchorClient: SorobanAnchorClient;
  public feePayerKeypair?: StellarSdk.Keypair;
  public orgKeypairs: Map<string, StellarSdk.Keypair>;

  private timer: NodeJS.Timeout | null = null;
  private ttlTimer: NodeJS.Timeout | null = null;
  private isProcessing = false;
  private lastRunAt: string | null = null;
  private lastTtlExtendAt: string | null = null;
  private totalAnchored = 0;
  private totalTtlsExtended = 0;
  private totalErrors = 0;
  private lastError: string | null = null;
  private lastResults: CheckpointBuildResult[] = [];

  constructor(options: CheckpointWorkerOptions = {}) {
    this.config = options.config || loadWorkerConfig();
    this.dbHandle = options.dbHandle;
    this.db = options.db || (this.dbHandle?.db as AppDatabase);
    this.orgKeypairs = options.orgKeypairs || new Map();

    if (this.config.feePayerSecret && this.config.feePayerSecret.startsWith('S')) {
      this.feePayerKeypair = StellarSdk.Keypair.fromSecret(this.config.feePayerSecret);
    } else if (options.feePayerKeypair) {
      this.feePayerKeypair = options.feePayerKeypair;
    }

    if (options.anchorClient) {
      this.anchorClient = options.anchorClient;
    } else if (this.config.skipBlockchain || !this.config.contractId) {
      this.anchorClient = new MockSorobanAnchorClient();
    } else {
      this.anchorClient = new StellarSorobanAnchorClient({
        rpcUrl: this.config.sorobanRpcUrl,
        networkPassphrase: this.config.stellarNetworkPassphrase,
        contractId: this.config.contractId,
        feePayerSecret: this.config.feePayerSecret,
      });
    }
  }

  public static async create(options: CheckpointWorkerOptions = {}): Promise<CheckpointWorker> {
    const config = options.config || loadWorkerConfig();
    let dbHandle = options.dbHandle;

    if (!dbHandle && !options.db) {
      dbHandle = await createDatabase({
        databaseUrl: config.databaseUrl,
        dataDir: config.storageDir ? `${config.storageDir}/proofbook.db` : undefined,
      });
    }

    return new CheckpointWorker({
      ...options,
      config,
      dbHandle,
      db: options.db || dbHandle?.db,
    });
  }

  /**
   * Processes uncheckpointed approved records for a single organization.
   */
  async processOrg(
    orgId: string,
    orgKeypair?: StellarSdk.Keypair
  ): Promise<CheckpointBuildResult | null> {
    const keypair = orgKeypair || this.orgKeypairs.get(orgId);
    return await buildAndAnchorCheckpoint({
      db: this.db,
      orgId,
      anchorClient: this.anchorClient,
      orgKeypair: keypair,
      feePayerKeypair: this.feePayerKeypair,
    });
  }

  /**
   * Processes uncheckpointed approved records across all registered organizations.
   */
  async processAllOrgs(): Promise<CheckpointBuildResult[]> {
    if (this.isProcessing) {
      console.log('[Worker] Run already in progress, skipping duplicate invocation');
      return [];
    }

    this.isProcessing = true;
    const results: CheckpointBuildResult[] = [];

    try {
      const allOrgs = await this.db.select().from(orgs);
      for (const org of allOrgs) {
        try {
          const res = await this.processOrg(org.id);
          if (res) {
            results.push(res);
            this.totalAnchored += 1;
            console.log(
              `[Worker] Anchored checkpoint #${res.onchainId} for org ${org.name} (${org.id}) [records: ${res.recordsCount}, root: ${res.root.slice(0, 16)}...]`
            );
          }
        } catch (err: any) {
          this.totalErrors += 1;
          this.lastError = err?.message || String(err);
          console.error(`[Worker] Failed anchoring checkpoint for org ${org.id}:`, err);
        }
      }

      this.lastRunAt = new Date().toISOString();
      this.lastResults = results;
    } finally {
      this.isProcessing = false;
    }

    return results;
  }

  /**
   * Extends Soroban state TTL for all organizations' active checkpoints and witnesses.
   */
  async extendTtlForActiveOrgs(): Promise<number> {
    if (!this.anchorClient.extendCheckpointTtl && !this.anchorClient.extendWitnessTtl) {
      return 0;
    }

    let extendedCount = 0;
    const allOrgs = await this.db.select().from(orgs);
    for (const org of allOrgs) {
      if (!org.stellarAddress) continue;
      const orgCheckpoints = await this.db
        .select()
        .from(checkpoints)
        .where(eq(checkpoints.orgId, org.id))
        .orderBy(asc(checkpoints.onchainId));

      for (const cp of orgCheckpoints) {
        if (!cp.onchainId) continue;

        if (this.anchorClient.extendCheckpointTtl) {
          try {
            await this.anchorClient.extendCheckpointTtl(org.stellarAddress, cp.onchainId);
            extendedCount += 1;
            this.totalTtlsExtended += 1;
          } catch (err: any) {
            this.totalErrors += 1;
            this.lastError = err?.message || String(err);
            console.error(`[Worker] Failed extending TTL for org ${org.id} cp #${cp.onchainId}:`, err);
          }
        }

        if (this.anchorClient.extendWitnessTtl) {
          const witnesses = await this.db
            .select()
            .from(checkpointWitnesses)
            .where(eq(checkpointWitnesses.checkpointId, cp.id));

          for (const w of witnesses) {
            try {
              await this.anchorClient.extendWitnessTtl(
                org.stellarAddress,
                cp.onchainId,
                w.auditorAddress
              );
              extendedCount += 1;
              this.totalTtlsExtended += 1;
            } catch (err: any) {
              this.totalErrors += 1;
              this.lastError = err?.message || String(err);
              console.error(
                `[Worker] Failed extending witness TTL for org ${org.id} cp #${cp.onchainId} auditor ${w.auditorAddress}:`,
                err
              );
            }
          }
        }
      }
    }

    this.lastTtlExtendAt = new Date().toISOString();
    return extendedCount;
  }

  /**
   * Starts periodic interval runner and TTL extender.
   */
  startInterval(seconds = this.config.intervalSeconds): void {
    if (this.timer) {
      clearInterval(this.timer);
    }
    if (this.ttlTimer) {
      clearInterval(this.ttlTimer);
    }

    console.log(`[Worker] Starting periodic checkpoint scheduler (interval: ${seconds}s)`);
    this.timer = setInterval(() => {
      this.processAllOrgs().catch((err) => {
        console.error('[Worker] Interval pass error:', err);
      });
    }, seconds * 1000);

    if (this.config.ttlExtendIntervalSeconds > 0) {
      this.ttlTimer = setInterval(() => {
        this.extendTtlForActiveOrgs().catch((err) => {
          console.error('[Worker] TTL extension pass error:', err);
        });
      }, this.config.ttlExtendIntervalSeconds * 1000);
    }
  }

  /**
   * Stops interval runner.
   */
  stopInterval(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
      console.log('[Worker] Periodic checkpoint scheduler stopped');
    }
    if (this.ttlTimer) {
      clearInterval(this.ttlTimer);
      this.ttlTimer = null;
    }
  }

  /**
   * Returns current health and status metrics.
   */
  getStatus(): WorkerStatus {
    return {
      active: this.timer !== null,
      intervalSeconds: this.config.intervalSeconds,
      lastRunAt: this.lastRunAt,
      lastTtlExtendAt: this.lastTtlExtendAt,
      totalAnchored: this.totalAnchored,
      totalTtlsExtended: this.totalTtlsExtended,
      totalErrors: this.totalErrors,
      lastError: this.lastError,
      lastResults: this.lastResults,
    };
  }

  /**
   * Cleans up resources.
   */
  async close(): Promise<void> {
    this.stopInterval();
    if (this.dbHandle) {
      await this.dbHandle.close();
    }
  }
}
