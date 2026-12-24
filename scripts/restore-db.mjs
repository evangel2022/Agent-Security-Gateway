#!/usr/bin/env node
/**
 * Restore an Agent Security Gateway SQLite database from a verified backup.
 *
 *   node scripts/restore-db.mjs artifacts/backups/asg-<timestamp>.sqlite --confirm
 *   node scripts/restore-db.mjs latest --confirm --db ./data/asg.sqlite --port 8787
 *   node scripts/restore-db.mjs <backup> --confirm --dry-run
 *
 * Safety behaviour:
 *  - Requires an explicit `--confirm`; without it nothing is touched.
 *  - Verifies the backup FIRST (SHA-256, read-only integrity_check, audit chain).
 *    A corrupt/tampered backup is refused before any file is moved.
 *  - Probes ASG_HOST:ASG_PORT (default 127.0.0.1:8787) and REFUSES if something is
 *    listening (the gateway is probably running). `--force` overrides only this
 *    probe; it does not skip verification. When nothing is listening we still
 *    warn that the script cannot prove the gateway is stopped.
 *  - Warns if -wal/-shm/-journal files exist next to the target database.
 *  - Moves the current DB (+ wal/shm/journal) to
 *    artifacts/pre-restore/<timestamp>/ (override with ASG_PRE_RESTORE_DIR).
 *  - Copies the backup into place, then re-verifies the restored file. On any
 *    failure the previous files are moved back (rollback).
 *  - Never writes to the backup file; never runs the gateway.
 *
 * Exit codes: 0 restored (or dry-run ok), 1 refused/failed (nothing left changed),
 *             2 usage error. Use --json for a machine-readable single object.
 */
import 'dotenv/config';
import { copyFileSync, existsSync, mkdirSync, renameSync, rmSync, statSync, unlinkSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { resolveBackupPath, verifyBackupFile } from './verify-backup.mjs';

const USAGE = [
  'Usage: node scripts/restore-db.mjs <backup|latest> --confirm [options]',
  '',
  'Options:',
  '  --confirm              Required. Proves the operator intends to replace the target database.',
  '  --db <path>            Target database (default: ASG_DB_PATH, else ./data/asg.sqlite).',
  '  --backup-dir <dir>     Backup directory used for "latest" and containment checks (default: ASG_BACKUP_DIR or ./artifacts/backups).',
  '  --pre-restore-dir <d>  Where moved files are kept (default: ASG_PRE_RESTORE_DIR or ./artifacts/pre-restore).',
  '  --host <host>          Host probed for a running gateway (default: ASG_HOST or 127.0.0.1).',
  '  --port <port>          Port probed for a running gateway (default: ASG_PORT or 8787).',
  '  --force                Override ONLY the TCP listening probe. Verification is still mandatory.',
  '  --dry-run              Verify the backup, probe the server and print the plan; change nothing.',
  '  --json                 Print a single JSON result object.',
  '  --help                 Show this help.',
  '',
  'Recommended sequence: stop the gateway, run this script with --confirm, start the gateway,',
  'run `npm run health`, then confirm audit integrity via GET /api/ops/status (or POST /api/audit/verify).',
].join('\n');

function parseArgs(argv) {
  const parsed = { positional: [], confirm: false, force: false, dryRun: false, json: false, help: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--confirm') parsed.confirm = true;
    else if (arg === '--force') parsed.force = true;
    else if (arg === '--dry-run') parsed.dryRun = true;
    else if (arg === '--json') parsed.json = true;
    else if (arg === '--help' || arg === '-h') parsed.help = true;
    else if (arg === '--db' || arg === '--backup-dir' || arg === '--pre-restore-dir' || arg === '--host' || arg === '--port') {
      const value = argv[i + 1];
      i += 1;
      if (value === undefined || value.startsWith('--')) parsed.unknown = `${arg} requires a value`;
      else if (arg === '--db') parsed.db = value;
      else if (arg === '--backup-dir') parsed.backupDir = value;
      else if (arg === '--pre-restore-dir') parsed.preRestoreDir = value;
      else if (arg === '--host') parsed.host = value;
      else if (arg === '--port') parsed.port = value;
    } else if (arg.startsWith('--')) {
      parsed.unknown = `Unknown option: ${arg}`;
    } else {
      parsed.positional.push(arg);
    }
  }
  return parsed;
}

function fail(args, code, reason, message, extra = {}) {
  if (args.json) {
    process.stdout.write(`${JSON.stringify({ ok: false, restored: false, reason, error: message, ...extra }, null, 2)}\n`);
  } else {
    process.stderr.write(`Restore refused/failed: ${message}\n`);
  }
  return code;
}

function uniqueDir(base, stamp) {
  let candidate = path.join(base, stamp);
  for (let suffix = 2; existsSync(candidate) && suffix < 1000; suffix += 1) candidate = path.join(base, `${stamp}-${suffix}`);
  return candidate;
}

/** Move a file, falling back to copy+unlink when source/destination are on different volumes. */
function moveFile(source, destination) {
  mkdirSync(path.dirname(destination), { recursive: true });
  try {
    renameSync(source, destination);
  } catch (error) {
    if (error && error.code !== 'EXDEV') throw error;
    copyFileSync(source, destination);
    unlinkSync(source);
  }
}

function probePort(host, port, timeoutMs = 500) {
  return new Promise((resolve) => {
    if (!Number.isInteger(port) || port <= 0 || port > 65535) {
      resolve({ listening: false, checked: false, timedOut: false });
      return;
    }
    let settled = false;
    const socket = net.createConnection({ host, port });
    const finish = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish({ listening: true, checked: true, timedOut: false }));
    socket.once('timeout', () => finish({ listening: false, checked: true, timedOut: true }));
    socket.once('error', () => finish({ listening: false, checked: true, timedOut: false }));
  });
}

const NEXT_STEPS = [
  'Start the gateway (for example `npm start` or `npm run dev:api`) and confirm the old process is gone.',
  'Run `npm run health` to check /health and /health/ready.',
  'Sign in and check GET /api/ops/status (audit.verified) or POST /api/audit/verify to confirm the audit hash chain.',
  'Review the pre-restore copy; keep it until the restored instance has been validated.',
];

async function main(argv) {
  const args = parseArgs(argv);
  if (args.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (args.unknown) return fail(args, 2, 'usage_error', `${args.unknown}\n${USAGE}`);
  if (args.positional.length !== 1) return fail(args, 2, 'usage_error', `Provide exactly one backup path or "latest".\n${USAGE}`);
  if (!args.confirm) {
    return fail(args, 2, 'confirm_required', 'Refusing to restore without --confirm. Re-run with the explicit --confirm flag after reading the plan.');
  }

  const backupDir = path.resolve(args.backupDir ?? process.env.ASG_BACKUP_DIR ?? './artifacts/backups');
  const rawTarget = args.db ?? process.env.ASG_DB_PATH ?? path.join(process.env.ASG_DATA_DIR ?? './data', 'asg.sqlite');
  if (rawTarget === ':memory:') return fail(args, 2, 'invalid_target', 'Cannot restore into an in-memory database (:memory:). Set ASG_DB_PATH to a file path.');
  const targetDb = path.resolve(rawTarget);
  const preRestoreBase = path.resolve(args.preRestoreDir ?? process.env.ASG_PRE_RESTORE_DIR ?? './artifacts/pre-restore');

  // Resolve + verify the backup before touching anything.
  let backupPath;
  try {
    backupPath = resolveBackupPath(args.positional[0], backupDir);
  } catch (error) {
    return fail(args, 1, 'backup_not_found', error instanceof Error ? error.message : String(error));
  }
  if (path.resolve(backupPath) === targetDb) {
    return fail(args, 1, 'target_is_backup', 'The target database path is the backup file itself. Refusing to overwrite a backup with itself.');
  }
  const targetRelativeToBackup = path.relative(backupDir, targetDb);
  if (targetRelativeToBackup === '' || (!targetRelativeToBackup.startsWith('..') && !path.isAbsolute(targetRelativeToBackup))) {
    return fail(args, 1, 'target_inside_backup_dir', 'The target database must not be inside the backup directory. Use --db to point at the live database path (for example ./data/asg.sqlite).');
  }
  if (existsSync(targetDb)) {
    let targetStat;
    try {
      targetStat = statSync(targetDb);
    } catch (error) {
      return fail(args, 1, 'target_unreadable', `Target database cannot be inspected: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!targetStat.isFile()) return fail(args, 1, 'invalid_target', `Target database path is not a regular file: ${targetDb}`);
  }

  let verification;
  try {
    verification = verifyBackupFile(backupPath);
  } catch (error) {
    return fail(args, 1, 'backup_unreadable', error instanceof Error ? error.message : String(error));
  }
  if (!verification.verified) {
    return fail(args, 1, 'backup_verification_failed', `Backup failed verification (${verification.reason}); nothing was changed.`, {
      backup: backupPath,
      verification: { verified: false, reason: verification.reason, integrity: verification.integrity, audit: verification.audit },
    });
  }

  // Probe for a running gateway. The TCP probe is evidence, not proof; the operator still owns the stop/start step.
  const rawHost = args.host ?? process.env.ASG_HOST ?? '127.0.0.1';
  const probeHost = rawHost === '0.0.0.0' || rawHost === '::' || rawHost === '[::]' ? '127.0.0.1' : rawHost;
  const probePortNumber = Number(args.port ?? process.env.ASG_PORT ?? 8787);
  const serverProbe = { host: probeHost, port: probePortNumber, ...(await probePort(probeHost, probePortNumber)) };
  const warnings = [];
  if (serverProbe.listening) {
    if (!args.force) {
      return fail(
        args,
        1,
        'server_listening',
        `A process is listening on ${probeHost}:${probePortNumber}; the gateway may still be running. Stop it, then re-run. Nothing was changed. (--force overrides only this probe; the backup was verified.)`,
        { backup: backupPath, target: targetDb, serverProbe },
      );
    }
    warnings.push(`A process is listening on ${probeHost}:${probePortNumber}; continuing only because --force was supplied.`);
  } else if (serverProbe.timedOut) {
    warnings.push(`The TCP probe to ${probeHost}:${probePortNumber} timed out; it is unknown whether a gateway is running. Ensure it is stopped before restoring.`);
  } else if (!serverProbe.checked) {
    warnings.push('The TCP probe was skipped (invalid ASG_PORT); it is unknown whether a gateway is running. Ensure it is stopped before restoring.');
  }

  const sidecarSuffixes = ['-wal', '-shm', '-journal'];
  const sidecarsPresent = sidecarSuffixes.filter((suffix) => existsSync(`${targetDb}${suffix}`));
  if (sidecarsPresent.length > 0) {
    warnings.push(`Found ${sidecarsPresent.map((suffix) => `${path.basename(targetDb)}${suffix}`).join(', ')} next to the target DB. This usually means the gateway is running or did not shut down cleanly; stop it and let SQLite close cleanly if possible.`);
  }
  warnings.push('Restore cannot prove the gateway is stopped. Stop the gateway before running this script and start it again afterwards.');
  if (!verification.audit.verified) warnings.push('Audit chain verification did not pass for the backup.');

  const plan = {
    backup: backupPath,
    backupSha256: verification.sha256,
    target: targetDb,
    preRestoreBase,
    filesToPreserve: ['', ...sidecarSuffixes].filter((suffix) => existsSync(`${targetDb}${suffix}`)).map((suffix) => `${path.basename(targetDb)}${suffix}`),
    serverProbe,
    warnings,
  };

  if (args.dryRun) {
    if (args.json) process.stdout.write(`${JSON.stringify({ ok: true, dryRun: true, restored: false, reason: null, ...plan, nextSteps: NEXT_STEPS }, null, 2)}\n`);
    else {
      process.stdout.write(`Dry run — no files changed.\nBackup: ${backupPath}\nBackup SHA-256: ${verification.sha256}\nBackup audit chain: ${verification.audit.eventCount} events, head ${verification.audit.headHash}\nTarget: ${targetDb}\nWould preserve: ${plan.filesToPreserve.join(', ') || '(no existing database files)'}\n${warnings.map((w) => `Warning: ${w}`).join('\n')}\n`);
    }
    return 0;
  }

  // Preserve the current DB + sidecars.
  const existing = ['', ...sidecarSuffixes].filter((suffix) => existsSync(`${targetDb}${suffix}`));
  const movedFiles = [];
  let preRestoreDir = null;
  try {
    if (existing.length > 0) {
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      preRestoreDir = uniqueDir(preRestoreBase, stamp);
      mkdirSync(preRestoreDir, { recursive: true });
      for (const suffix of existing) {
        const source = `${targetDb}${suffix}`;
        const destination = path.join(preRestoreDir, `${path.basename(targetDb)}${suffix}`);
        moveFile(source, destination);
        movedFiles.push(destination);
      }
    }
  } catch (error) {
    // Best effort: put back anything already moved.
    for (const destination of movedFiles.reverse()) {
      const suffix = destination.slice(path.join(preRestoreDir, path.basename(targetDb)).length);
      try {
        if (existsSync(destination)) moveFile(destination, `${targetDb}${suffix}`);
      } catch {
        // report the original failure; the operator can recover from the pre-restore directory
      }
    }
    return fail(args, 1, 'preserve_failed', `Could not move the current database aside: ${error instanceof Error ? error.message : String(error)}`, { backup: backupPath, target: targetDb, preRestoreDir });
  }

  const rollback = () => {
    try {
      for (const suffix of ['', ...sidecarSuffixes]) {
        const file = `${targetDb}${suffix}`;
        if (existsSync(file)) rmSync(file, { force: true });
      }
      for (const destination of movedFiles) {
        if (!existsSync(destination)) continue;
        const suffix = destination.slice(path.join(preRestoreDir, path.basename(targetDb)).length);
        moveFile(destination, `${targetDb}${suffix}`);
      }
    } catch {
      // Rollback is best effort; the caller reports the pre-restore directory so files remain recoverable.
    }
  };

  // Copy the backup into place (temp file + rename on the target volume).
  const tempTarget = `${targetDb}.restore-tmp-${process.pid}-${Date.now()}`;
  try {
    mkdirSync(path.dirname(targetDb), { recursive: true });
    copyFileSync(backupPath, tempTarget);
    renameSync(tempTarget, targetDb);
  } catch (error) {
    try {
      if (existsSync(tempTarget)) rmSync(tempTarget, { force: true });
    } catch {
      // best effort
    }
    rollback();
    return fail(args, 1, 'copy_failed', `Copying the backup into place failed: ${error instanceof Error ? error.message : String(error)}. Previous files were moved back where possible.`, { backup: backupPath, target: targetDb, preRestoreDir, movedFiles });
  }

  // Re-verify the restored file; roll back if the copy is not byte-identical/valid.
  let restored;
  try {
    restored = verifyBackupFile(targetDb, { expectedSha256: verification.sha256 });
  } catch (error) {
    restored = { verified: false, reason: 'restored_file_unreadable', error: error instanceof Error ? error.message : String(error) };
  }
  if (!restored.verified) {
    rollback();
    return fail(args, 1, 'restored_verification_failed', `The restored file failed post-copy verification (${restored.reason}). Previous files were moved back where possible.`, { backup: backupPath, target: targetDb, preRestoreDir, movedFiles, restored });
  }

  const result = {
    ok: true,
    restored: true,
    reason: null,
    backup: backupPath,
    backupSha256: verification.sha256,
    target: targetDb,
    preRestoreDir,
    movedFiles,
    restoredSha256: restored.sha256,
    verified: true,
    integrityOk: restored.integrity.ok,
    audit: { eventCount: restored.audit.eventCount, lastEventHash: restored.audit.lastEventHash, headHash: restored.audit.headHash, verified: restored.audit.verified },
    serverProbe,
    warnings,
    nextSteps: NEXT_STEPS,
  };
  if (args.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    process.stdout.write(
      [
        'Restore complete and verified.',
        `Backup: ${backupPath}`,
        `SHA-256: ${verification.sha256}`,
        `Target: ${targetDb}`,
        `Previous files moved to: ${preRestoreDir ?? '(none — no database files existed at the target)'}`,
        `Restored audit chain: ${restored.audit.eventCount} events, head ${restored.audit.headHash}`,
        ...warnings.map((warning) => `Warning: ${warning}`),
        '',
        'Next steps:',
        ...NEXT_STEPS.map((step, index) => `  ${index + 1}. ${step}`),
        '',
      ].join('\n'),
    );
  }
  return 0;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    process.stderr.write(`Restore failed: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
