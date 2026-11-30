import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  verifyProofBundle,
  verifyCheckpointChain,
  ProofBundle,
  VerificationReport,
  CheckpointChainEntry,
  ChainVerificationReport,
} from '@proofbook/verifier';

// ANSI terminal colors
const isColorSupported =
  !process.env.NO_COLOR &&
  (process.stdout.isTTY || process.env.FORCE_COLOR !== undefined);

const c = {
  reset: isColorSupported ? '\x1b[0m' : '',
  bold: isColorSupported ? '\x1b[1m' : '',
  dim: isColorSupported ? '\x1b[2m' : '',
  green: isColorSupported ? '\x1b[32m' : '',
  red: isColorSupported ? '\x1b[31m' : '',
  yellow: isColorSupported ? '\x1b[33m' : '',
  blue: isColorSupported ? '\x1b[34m' : '',
  cyan: isColorSupported ? '\x1b[36m' : '',
  gray: isColorSupported ? '\x1b[90m' : '',
};

function printHelp() {
  console.log(`
${c.bold}Proofbook PB1 Verifier CLI${c.reset}

${c.bold}USAGE:${c.reset}
  proofbook verify <path-or-dir>... [options]
  proofbook verify-chain <path-to-checkpoints.json> [options]
  proofbook inspect <path-to-bundle.json> [options]

${c.bold}COMMANDS:${c.reset}
  verify <target>...        Verifies one or more PB1 proof bundles (files or directories)
  verify-chain <file>       Verifies hash-chain continuity and monotonicity of checkpoints
  inspect <file>            Inspects a PB1 proof bundle metadata without network calls

${c.bold}OPTIONS:${c.reset}
  -n, --network <name>      Stellar network ('testnet', 'public', or 'standalone')
  -c, --contract <id>       Override Soroban contract ID
  --rpc-url <url>           Override Soroban RPC URL
  --auditor <address>       Stellar auditor address to check (repeatable)
  --skip-blockchain         Perform offline cryptographic verification only
  --offline                 Alias for --skip-blockchain
  --json                    Output full report as JSON
  -v, --verbose             Print detailed intermediate proof values
  -h, --help                Show this help message

${c.bold}EXAMPLES:${c.reset}
  proofbook verify ./spec/test-vectors/sample-bundle.json --network testnet
  proofbook verify ./bundle1.json ./bundle2.json --skip-blockchain
  proofbook verify ./bundles-dir --skip-blockchain --json
  proofbook inspect ./spec/test-vectors/sample-bundle.json
  proofbook verify-chain ./checkpoints.json --json
  proofbook verify ./bundle.json --network testnet --auditor GA...ABCD --auditor GB...EFGH
`);
}

function formatLeader(label: string, totalWidth = 28): string {
  const dots = '.'.repeat(Math.max(2, totalWidth - label.length));
  return `${label} ${c.gray}${dots}${c.reset} `;
}

export function renderTerminalReport(
  report: VerificationReport,
  bundlePath: string,
  bundle: ProofBundle,
  options: { verbose?: boolean } = {}
): void {
  const shortRecord = bundle.record?.record_id || 'Unknown';
  const network = bundle.network || 'standalone';
  const checkpointId = report.onChain?.checkpointId ?? bundle.checkpoint_id ?? 1;

  console.log(`\n${c.bold}${c.cyan}Proofbook PB1 Audit Verifier${c.reset} ${c.dim}v0.1.0${c.reset}`);
  console.log(`${c.gray}Bundle:     ${c.reset}${path.resolve(bundlePath)}`);
  console.log(`${c.gray}Record ID:  ${c.reset}${shortRecord} ${c.gray}(Network: ${network})${c.reset}`);
  console.log(`${c.dim}${'─'.repeat(58)}${c.reset}`);

  // 1. Recomputed leaf
  const leafStatus = report.recomputedLeaf ? `${c.green}OK${c.reset}` : `${c.red}FAIL${c.reset}`;
  const leafPreview = report.recomputedLeaf
    ? ` ${c.gray}[${report.recomputedLeaf.slice(0, 8)}...${report.recomputedLeaf.slice(-6)}]${c.reset}`
    : '';
  console.log(`${formatLeader('Recomputed leaf')}${leafStatus}${leafPreview}`);

  // 2. Merkle path to root
  const merkleStep = report.steps.find((s) => s.name === 'Merkle Path');
  const merkleOk = merkleStep ? merkleStep.passed : false;
  const merkleStatus = merkleOk ? `${c.green}OK${c.reset}` : `${c.red}FAIL${c.reset}`;
  const pathDetail = bundle.merkle_path ? ` ${c.gray}(${bundle.merkle_path.length} steps)${c.reset}` : '';
  console.log(`${formatLeader('Merkle path to root')}${merkleStatus}${pathDetail}`);

  // 3. On-chain checkpoint
  if (report.onChain) {
    const cp = report.onChain;
    const cpOk = cp.verified;
    const cpLabel = `On-chain checkpoint #${cp.checkpointId}`;
    if (cpOk) {
      console.log(
        `${formatLeader(cpLabel)}${c.green}root matches${c.reset} ${c.gray}(ledger ${cp.ledger})${c.reset}`
      );
    } else {
      console.log(
        `${formatLeader(cpLabel)}${c.red}ROOT MISMATCH${c.reset} ${c.gray}(on-chain: ${cp.anchoredRoot.slice(0, 8)}...)${c.reset}`
      );
    }
  } else {
    const cpStep = report.steps.find((s) => s.name === 'On-Chain Checkpoint');
    const cpLabel = `On-chain checkpoint #${checkpointId}`;
    if (cpStep && !cpStep.passed) {
      console.log(`${formatLeader(cpLabel)}${c.red}FAIL${c.reset} ${c.gray}(${cpStep.message})${c.reset}`);
    } else {
      console.log(`${formatLeader(cpLabel)}${c.yellow}SKIPPED${c.reset} ${c.gray}(offline mode)${c.reset}`);
    }
  }

  // 4. Author signature
  const authorStatus = report.authorVerified ? `${c.green}OK${c.reset}` : `${c.red}FAIL${c.reset}`;
  const authorKey = bundle.record?.author ? ` ${c.gray}(${bundle.record.author.slice(0, 8)}...)${c.reset}` : '';
  console.log(`${formatLeader('Author signature')}${authorStatus}${authorKey}`);

  // 5. Approver signatures
  const appTotal = report.approverTotal;
  const appVerified = report.approverCountVerified;
  const approverOk = appTotal === 0 || appVerified === appTotal;
  const approverStatus = approverOk ? `${c.green}OK${c.reset}` : `${c.red}FAIL${c.reset}`;
  const approverDetail =
    appTotal === 0
      ? ` ${c.gray}(none present)${c.reset}`
      : ` ${c.gray}(${appVerified} of ${appTotal} verified)${c.reset}`;
  console.log(`${formatLeader('Approver signatures')}${approverStatus}${approverDetail}`);

  // 6. Auditor witnesses
  const witnesses = report.onChain?.witnesses || [];
  const witnessCount = witnesses.length;
  const witnessPreview =
    witnessCount > 0
      ? ` ${c.gray}(${witnesses.map((w) => w.auditor.slice(0, 8) + '...').join(', ')})${c.reset}`
      : ` ${c.gray}(none recorded)${c.reset}`;
  console.log(`${formatLeader('Auditor witnesses')}${witnessCount}${witnessPreview}`);

  console.log(`${c.dim}${'─'.repeat(58)}${c.reset}`);

  // Final Result
  if (report.valid) {
    console.log(`${c.bold}RESULT: ${c.green}VERIFIED ✓${c.reset}\n`);
  } else {
    console.log(`${c.bold}RESULT: ${c.red}FAILED ✗${c.reset}\n`);
    if (report.errors.length > 0) {
      console.log(`${c.bold}${c.red}Audit Discrepancies:${c.reset}`);
      for (const err of report.errors) {
        console.log(`  ${c.red}•${c.reset} ${err}`);
      }
      console.log();
    }
  }

  if (options.verbose) {
    console.log(`${c.dim}Verification Steps Detail:${c.reset}`);
    for (const step of report.steps) {
      const mark = step.passed ? `${c.green}✓${c.reset}` : `${c.red}✗${c.reset}`;
      console.log(`  ${mark} ${c.bold}${step.name}:${c.reset} ${step.message}`);
    }
    console.log();
  }
}

export interface BundleInspectionSummary {
  version: string;
  network: string;
  org: string | null;
  contractId: string | null;
  checkpointId: number | null;
  recordId: string;
  createdAt: string;
  author: string;
  disclosureMode: 'selective' | 'full';
  disclosedFields: string[];
  merklePathDepth: number;
  approverCount: number;
  auditors: string[];
  expectedRoot: string;
}

export function inspectBundle(bundle: ProofBundle): BundleInspectionSummary {
  const disclosedFields = Object.keys(bundle.record?.disclosed_fields || {}).sort();
  const hasFieldProofs = Boolean(
    bundle.record?.field_proofs && Object.keys(bundle.record.field_proofs).length > 0
  );
  const auditors = bundle.auditors
    ? [...bundle.auditors]
    : bundle.auditor
      ? [bundle.auditor]
      : [];

  return {
    version: bundle.version || 'unknown',
    network: bundle.network || 'standalone',
    org: bundle.org || null,
    contractId: bundle.contract_id || null,
    checkpointId: bundle.checkpoint_id ?? null,
    recordId: bundle.record?.record_id || 'unknown',
    createdAt: bundle.record?.created_at || 'unknown',
    author: bundle.record?.author || 'unknown',
    disclosureMode: hasFieldProofs ? 'selective' : 'full',
    disclosedFields,
    merklePathDepth: Array.isArray(bundle.merkle_path) ? bundle.merkle_path.length : 0,
    approverCount: Array.isArray(bundle.signatures?.approvers)
      ? bundle.signatures.approvers.length
      : 0,
    auditors,
    expectedRoot: bundle.expected_root || '',
  };
}

function collectBundleFiles(targets: string[]): { files: string[]; missing: string[] } {
  const files: string[] = [];
  const missing: string[] = [];

  for (const target of targets) {
    const resolved = path.resolve(target);
    if (!fs.existsSync(resolved)) {
      missing.push(resolved);
      continue;
    }
    const stat = fs.statSync(resolved);
    if (stat.isDirectory()) {
      const entries = fs
        .readdirSync(resolved)
        .filter((name) => name.toLowerCase().endsWith('.json'))
        .sort()
        .map((name) => path.join(resolved, name));
      files.push(...entries);
    } else {
      files.push(resolved);
    }
  }

  return { files, missing };
}

export async function main(args: string[] = process.argv.slice(2)): Promise<number> {
  const optionsConfig = {
    network: { type: 'string' as const, short: 'n' },
    contract: { type: 'string' as const, short: 'c' },
    'rpc-url': { type: 'string' as const },
    auditor: { type: 'string' as const, multiple: true },
    'skip-blockchain': { type: 'boolean' as const, default: false },
    offline: { type: 'boolean' as const, default: false },
    json: { type: 'boolean' as const, default: false },
    verbose: { type: 'boolean' as const, short: 'v', default: false },
    help: { type: 'boolean' as const, short: 'h', default: false },
  };

  let parsed;
  try {
    parsed = parseArgs({
      args,
      options: optionsConfig,
      allowPositionals: true,
    });
  } catch (err: any) {
    console.error(`${c.red}Argument Error:${c.reset} ${err.message}`);
    printHelp();
    return 1;
  }

  if (parsed.values.help) {
    printHelp();
    return 0;
  }

  const positionals = parsed.positionals;
  const first = positionals[0];

  if (first === 'inspect') {
    const target = positionals[1];
    if (!target) {
      console.error(`${c.red}Error:${c.reset} Missing path to bundle file.`);
      printHelp();
      return 1;
    }
    const resolved = path.resolve(target);
    if (!fs.existsSync(resolved)) {
      console.error(`${c.red}File Not Found:${c.reset} "${resolved}" does not exist.`);
      return 1;
    }
    let bundle: ProofBundle;
    try {
      bundle = JSON.parse(fs.readFileSync(resolved, 'utf8')) as ProofBundle;
    } catch (err: any) {
      console.error(`${c.red}JSON Parse Error:${c.reset} Failed to read bundle: ${err.message}`);
      return 1;
    }

    const summary = inspectBundle(bundle);
    if (parsed.values.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log(`\n${c.bold}${c.cyan}Proofbook Bundle Inspection${c.reset}`);
      console.log(`${c.gray}Bundle:           ${c.reset}${resolved}`);
      console.log(`${c.gray}Format Version:   ${c.reset}${summary.version}`);
      console.log(`${c.gray}Network:          ${c.reset}${summary.network}`);
      console.log(`${c.gray}Organization:     ${c.reset}${summary.org || 'N/A'}`);
      console.log(`${c.gray}Contract ID:      ${c.reset}${summary.contractId || 'N/A'}`);
      console.log(`${c.gray}Checkpoint ID:    ${c.reset}${summary.checkpointId ?? 'N/A'}`);
      console.log(`${c.gray}Record ID:        ${c.reset}${summary.recordId}`);
      console.log(`${c.gray}Created At:       ${c.reset}${summary.createdAt}`);
      console.log(`${c.gray}Author:           ${c.reset}${summary.author}`);
      console.log(`${c.gray}Disclosure Mode:  ${c.reset}${summary.disclosureMode}`);
      console.log(`${c.gray}Disclosed Fields: ${c.reset}${summary.disclosedFields.join(', ') || 'none'}`);
      console.log(`${c.gray}Merkle Depth:     ${c.reset}${summary.merklePathDepth}`);
      console.log(`${c.gray}Approvers:        ${c.reset}${summary.approverCount}`);
      console.log(`${c.gray}Auditors:         ${c.reset}${summary.auditors.join(', ') || 'none'}`);
      console.log(`${c.gray}Expected Root:    ${c.reset}${summary.expectedRoot}\n`);
    }
    return 0;
  }

  if (first === 'verify-chain') {
    const target = positionals[1];
    if (!target) {
      console.error(`${c.red}Error:${c.reset} Missing path to checkpoints JSON file.`);
      printHelp();
      return 1;
    }
    const resolved = path.resolve(target);
    if (!fs.existsSync(resolved)) {
      console.error(`${c.red}File Not Found:${c.reset} "${resolved}" does not exist.`);
      return 1;
    }
    let parsedJson: any;
    try {
      parsedJson = JSON.parse(fs.readFileSync(resolved, 'utf8'));
    } catch (err: any) {
      console.error(`${c.red}JSON Parse Error:${c.reset} Failed to read checkpoints: ${err.message}`);
      return 1;
    }

    const rawList: any[] = Array.isArray(parsedJson)
      ? parsedJson
      : Array.isArray(parsedJson?.checkpoints)
        ? parsedJson.checkpoints
        : [];

    if (!Array.isArray(parsedJson) && !Array.isArray(parsedJson?.checkpoints)) {
      console.error(
        `${c.red}Format Error:${c.reset} Expected a JSON array of checkpoints or { "checkpoints": [...] }.`
      );
      return 1;
    }

    const entries: CheckpointChainEntry[] = rawList.map((item) => ({
      id: Number(item.onchainId ?? item.id),
      root: String(item.root || ''),
      prevRoot: String(item.prevRoot ?? item.prev_root ?? ''),
      recordCount: item.recordCount ?? item.record_count ?? 0,
      periodStart: item.periodStart ?? item.period_start ?? 0,
      periodEnd: item.periodEnd ?? item.period_end ?? 0,
    }));

    const report: ChainVerificationReport = verifyCheckpointChain(entries);

    if (parsed.values.json) {
      console.log(JSON.stringify(report, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2));
    } else {
      console.log(`\n${c.bold}${c.cyan}Proofbook Checkpoint Chain Verifier${c.reset}`);
      console.log(`${c.gray}File:             ${c.reset}${resolved}`);
      console.log(`${c.gray}Checkpoints:      ${c.reset}${report.totalCheckpoints}`);
      console.log(
        `${c.gray}Genesis Anchored: ${c.reset}${report.genesisAnchored ? `${c.green}YES${c.reset}` : `${c.red}NO${c.reset}`}`
      );
      console.log(`${c.gray}Latest Root:      ${c.reset}${report.latestRoot || 'N/A'}`);
      console.log(`${c.dim}${'─'.repeat(58)}${c.reset}`);
      for (const link of report.links) {
        const mark = link.valid ? `${c.green}OK${c.reset}` : `${c.red}FAIL${c.reset}`;
        console.log(
          `${formatLeader(`Checkpoint #${link.checkpointId}`)}${mark}${link.error ? ` ${c.gray}(${link.error})${c.reset}` : ''}`
        );
      }
      console.log(`${c.dim}${'─'.repeat(58)}${c.reset}`);
      if (report.valid) {
        console.log(`${c.bold}CHAIN RESULT: ${c.green}VERIFIED ✓${c.reset}\n`);
      } else {
        console.log(`${c.bold}CHAIN RESULT: ${c.red}FAILED ✗${c.reset}\n`);
        for (const err of report.errors) {
          console.log(`  ${c.red}•${c.reset} ${err}`);
        }
        console.log();
      }
    }

    return report.valid ? 0 : 1;
  }

  let targets: string[] = [];
  if (first === 'verify') {
    targets = positionals.slice(1);
  } else if (first && fs.existsSync(first)) {
    targets = positionals;
  } else {
    console.error(`${c.red}Error:${c.reset} Please provide a path to a PB1 proof bundle.`);
    printHelp();
    return 1;
  }

  if (targets.length === 0) {
    console.error(`${c.red}Error:${c.reset} Missing path to bundle file.`);
    printHelp();
    return 1;
  }

  const { files, missing } = collectBundleFiles(targets);
  if (missing.length > 0) {
    for (const m of missing) {
      console.error(`${c.red}File Not Found:${c.reset} "${m}" does not exist.`);
    }
    return 1;
  }

  if (files.length === 0) {
    console.error(`${c.red}Error:${c.reset} No JSON bundle files found in target(s).`);
    return 1;
  }

  const auditorsToCheck: string[] = Array.isArray(parsed.values.auditor)
    ? parsed.values.auditor
    : parsed.values.auditor
      ? [parsed.values.auditor]
      : [];

  // Single-bundle mode preserves exact single-report output format
  if (files.length === 1) {
    const resolvedPath = files[0];
    let bundle: ProofBundle;
    try {
      const rawContent = fs.readFileSync(resolvedPath, 'utf8');
      bundle = JSON.parse(rawContent) as ProofBundle;
    } catch (err: any) {
      console.error(`${c.red}JSON Parse Error:${c.reset} Failed to read bundle: ${err.message}`);
      return 1;
    }

    const network = parsed.values.network || bundle.network || 'testnet';
    const skipBlockchain =
      Boolean(parsed.values['skip-blockchain']) ||
      Boolean(parsed.values.offline) ||
      network === 'standalone';

    const report = await verifyProofBundle(bundle, {
      skipBlockchain,
      contractId: parsed.values.contract,
      rpcUrl: parsed.values['rpc-url'],
      auditorsToCheck,
    });

    if (parsed.values.json) {
      console.log(JSON.stringify(report, (k, v) => (typeof v === 'bigint' ? v.toString() : v), 2));
    } else {
      renderTerminalReport(report, resolvedPath, bundle, {
        verbose: Boolean(parsed.values.verbose),
      });
    }

    return report.valid ? 0 : 1;
  }

  // Batch verification mode
  const results: Array<{ file: string; valid: boolean; recordId?: string; errors: string[] }> = [];
  for (const file of files) {
    let bundle: ProofBundle;
    try {
      bundle = JSON.parse(fs.readFileSync(file, 'utf8')) as ProofBundle;
    } catch (err: any) {
      results.push({ file, valid: false, errors: [`JSON Parse Error: ${err.message}`] });
      continue;
    }

    const network = parsed.values.network || bundle.network || 'testnet';
    const skipBlockchain =
      Boolean(parsed.values['skip-blockchain']) ||
      Boolean(parsed.values.offline) ||
      network === 'standalone';

    const report = await verifyProofBundle(bundle, {
      skipBlockchain,
      contractId: parsed.values.contract,
      rpcUrl: parsed.values['rpc-url'],
      auditorsToCheck,
    });

    results.push({
      file,
      valid: report.valid,
      recordId: report.recordId,
      errors: report.errors,
    });
  }

  const passedCount = results.filter((r) => r.valid).length;
  const failedCount = results.length - passedCount;
  const allValid = failedCount === 0;

  if (parsed.values.json) {
    console.log(
      JSON.stringify(
        {
          valid: allValid,
          total: results.length,
          passed: passedCount,
          failed: failedCount,
          results,
        },
        null,
        2
      )
    );
  } else {
    console.log(`\n${c.bold}${c.cyan}Proofbook PB1 Batch Verification${c.reset}`);
    console.log(`${c.dim}${'─'.repeat(58)}${c.reset}`);
    for (const r of results) {
      const mark = r.valid ? `${c.green}PASS${c.reset}` : `${c.red}FAIL${c.reset}`;
      console.log(`  ${mark}  ${path.basename(r.file)} ${c.gray}(${r.recordId || 'unknown'})${c.reset}`);
      if (!r.valid && r.errors.length > 0) {
        console.log(`        ${c.red}•${c.reset} ${r.errors[0]}`);
      }
    }
    console.log(`${c.dim}${'─'.repeat(58)}${c.reset}`);
    console.log(
      `${c.bold}BATCH RESULT: ${passedCount}/${results.length} bundles verified${c.reset}\n`
    );
  }

  return allValid ? 0 : 1;
}

// Execute when invoked directly
if (import.meta.url === `file://${process.argv[1]}`) {
  main().then((code) => {
    process.exit(code);
  });
}
