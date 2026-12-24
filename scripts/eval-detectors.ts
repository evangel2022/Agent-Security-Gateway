#!/usr/bin/env node
/**
 * V1.1 detector corpus evaluation (deterministic + heuristic, model disabled).
 *
 * Usage:
 *   npx tsx scripts/eval-detectors.ts
 *   npx tsx scripts/eval-detectors.ts --out artifacts/detection/detection-eval.json
 *
 * Writes a JSON report with honest metrics computed from the actual layered
 * pipeline. The built-in corpus is CURATED and SYNTHETIC — the metrics are not
 * production accuracy. No external network calls and no database are used.
 */
import path from 'node:path';
import { CORPUS_HASH, CORPUS_VERSION, corpusSummary } from '../server/detection/corpus';
import {
  EVAL_ARTIFACT_RELATIVE_PATH,
  evaluateCorpus,
  writeEvaluationArtifact,
} from '../server/detection/evaluation';

function parseArgs(argv: string[]): { out?: string; help: boolean } {
  let out: string | undefined;
  let help = false;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') help = true;
    else if (arg === '--out') {
      out = argv[index + 1];
      index += 1;
    } else if (arg.startsWith('--out=')) out = arg.slice('--out='.length);
  }
  return { out, help };
}

function pct(value: number | null): string {
  return value === null ? 'n/a' : `${(value * 100).toFixed(1)}%`;
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log('Usage: npx tsx scripts/eval-detectors.ts [--out <path>]');
    console.log(`Default output: ${EVAL_ARTIFACT_RELATIVE_PATH}`);
    return;
  }
  const allowlist = (process.env.ASG_NETWORK_ALLOWLIST ?? 'docs.asg.demo')
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);

  const evaluation = await evaluateCorpus({
    evaluatedBy: 'scripts/eval-detectors.ts',
    allowlist,
  });
  const artifact = writeEvaluationArtifact(evaluation, args.out);

  const summary = evaluation.summary;
  console.log('=== ASG V1.1 detection corpus evaluation (deterministic + heuristic) ===');
  console.log(`Corpus: ${corpusSummary().total} cases (${corpusSummary().benign} benign, ${corpusSummary().attacks} attacks), version ${CORPUS_VERSION}, hash ${CORPUS_HASH.slice(0, 16)}…`);
  console.log(`Mode: ${evaluation.mode.layers.join(' + ')}; model-assisted excluded (disabled).`);
  console.log('');
  console.log('Block-level (expected block vs actual block):');
  console.log(`  TP=${summary.blockLevel.tp} FP=${summary.blockLevel.fp} FN=${summary.blockLevel.fn} TN=${summary.blockLevel.tn}`);
  console.log(`  precision=${pct(summary.blockLevel.precision)} recall=${pct(summary.blockLevel.recall)} F1=${pct(summary.blockLevel.f1)} accuracy=${pct(summary.blockLevel.accuracy)}`);
  console.log('Actionable-level (expected block|redact vs actual block|redact):');
  console.log(`  TP=${summary.actionable.tp} FP=${summary.actionable.fp} FN=${summary.actionable.fn} TN=${summary.actionable.tn}`);
  console.log(`  precision=${pct(summary.actionable.precision)} recall=${pct(summary.actionable.recall)} F1=${pct(summary.actionable.f1)}`);
  console.log(`Action accuracy (exact expected vs actual): ${summary.actionAccuracy.matched}/${summary.actionAccuracy.total} = ${pct(summary.actionAccuracy.accuracy)}`);
  console.log(`Benign: allowed=${summary.benign.allowed}, review-flagged=${summary.benign.reviewFlagged}, blocked=${summary.benign.blocked}`);
  console.log('');
  console.log('Per-category recall (block-level):');
  for (const category of evaluation.perCategory) {
    if (category.kind === 'benign') {
      console.log(`  ${category.category.padEnd(24)} cases=${String(category.cases).padStart(2)}  allowed=${category.actualActionCounts.allow}  blocked(FP)=${category.falsePositives}  review-flags=${category.reviewFlags}`);
    } else {
      const redactNote = category.expectedActionCounts.redact ? `  redact-expected=${category.expectedActionCounts.redact}` : '';
      console.log(`  ${category.category.padEnd(24)} cases=${String(category.cases).padStart(2)}  blocked=${category.detected}/${category.expectedActionCounts.block}${redactNote}  missed=${category.missed}  recall=${pct(category.blockLevel.recall)}`);
    }
  }
  console.log('');
  console.log(`False negatives (${evaluation.misses.length}): ${evaluation.misses.map((item) => item.id).join(', ') || 'none'}`);
  for (const miss of evaluation.misses) console.log(`  - ${miss.id} [${miss.category}] expected=${miss.expectedAction} actual=${miss.actualAction} :: ${miss.why}${miss.note ? ` (${miss.note})` : ''}`);
  console.log(`False positives (${evaluation.falsePositives.length}): ${evaluation.falsePositives.map((item) => item.id).join(', ') || 'none'}`);
  for (const fp of evaluation.falsePositives) console.log(`  - ${fp.id} "${fp.title}" actual=${fp.actualAction} detectors=${fp.contributingDetectors.join(', ')}${fp.note ? ` (${fp.note})` : ''}`);
  if (evaluation.benignReviewFlags.length) {
    console.log(`Benign review flags (not blocks): ${evaluation.benignReviewFlags.map((item) => item.id).join(', ')}`);
  }
  console.log('');
  console.log(`DISCLAIMER: ${evaluation.disclaimer}`);
  console.log(`Artifact: ${artifact.path} (${artifact.bytes} bytes, sha256 ${artifact.sha256})`);
  console.log(`Relative: ${path.relative(process.cwd(), artifact.path)}`);
}

main().catch((error) => {
  console.error('[eval-detectors] failed:', error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
