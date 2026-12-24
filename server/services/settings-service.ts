import type { AppDatabase } from '../db/database';
import type { AuditService } from './audit-service';
import { badRequest } from '../http/errors';

export interface ConsoleSettingsView {
  promptResponseLogging: 'off' | 'metadata' | 'full';
  credentialRedaction: boolean;
  piiDetection: boolean;
  sensitiveDataMasking: boolean;
  /** V1.1 MFA enrollment policy: optional (default), required for privileged roles, or required for all admins. */
  mfaPolicy: 'optional' | 'required_privileged' | 'required_all';
  logRetentionDays: 30 | 90 | 180 | 365;
  auditAccessControl: 'security_team' | 'least_privilege' | 'all_admins';
  auditIntegrityStatus: 'verified' | 'pending_review';
  auditLastVerifiedAt: string;
  auditSealedEvents: number;
  auditChainHash: string;
  defaultDeny: boolean;
  controlledBy: {
    credentialRedaction: 'locked_on';
    piiDetection: 'locked_on';
    sensitiveDataMasking: 'locked_on';
    defaultDeny: 'locked_on';
    promptResponseLogging: 'metadata_only_enforced';
  };
}

const DEFAULTS: Record<string, unknown> = {
  promptResponseLogging: 'metadata',
  credentialRedaction: true,
  piiDetection: true,
  sensitiveDataMasking: true,
  mfaPolicy: 'optional',
  logRetentionDays: 30,
  auditAccessControl: 'least_privilege',
  auditIntegrityStatus: 'verified',
  auditLastVerifiedAt: '',
  auditSealedEvents: 0,
  auditChainHash: 'GENESIS',
  defaultDeny: true,
};

function parseJson(value: string | undefined, fallback: unknown): unknown {
  if (value === undefined) return fallback;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return fallback;
  }
}

export function getSetting<T>(db: AppDatabase, key: string, fallback: T): T {
  const row = db.get<{ value_json: string }>('SELECT value_json FROM settings WHERE key = ?', key);
  return parseJson(row?.value_json, fallback) as T;
}

export function readSettings(db: AppDatabase): ConsoleSettingsView {
  const values: Record<string, unknown> = {};
  for (const row of db.all<{ key: string; value_json: string }>('SELECT key, value_json FROM settings')) {
    values[row.key] = parseJson(row.value_json, null);
  }
  const merged = { ...DEFAULTS, ...values };
  return {
    promptResponseLogging: (merged.promptResponseLogging as ConsoleSettingsView['promptResponseLogging']) ?? 'metadata',
    // Security controls are always enforced in this RC, irrespective of legacy display preferences.
    credentialRedaction: true,
    piiDetection: true,
    sensitiveDataMasking: true,
    mfaPolicy: (['optional', 'required_privileged', 'required_all'].includes(String(merged.mfaPolicy)) ? String(merged.mfaPolicy) : 'optional') as ConsoleSettingsView['mfaPolicy'],
    logRetentionDays: ([30, 90, 180, 365].includes(Number(merged.logRetentionDays)) ? Number(merged.logRetentionDays) : 30) as ConsoleSettingsView['logRetentionDays'],
    auditAccessControl: (merged.auditAccessControl as ConsoleSettingsView['auditAccessControl']) ?? 'least_privilege',
    auditIntegrityStatus: (merged.auditIntegrityStatus as ConsoleSettingsView['auditIntegrityStatus']) ?? 'verified',
    auditLastVerifiedAt: String(merged.auditLastVerifiedAt ?? ''),
    auditSealedEvents: Number(merged.auditSealedEvents ?? 0),
    auditChainHash: String(merged.auditChainHash ?? 'GENESIS'),
    defaultDeny: true,
    controlledBy: {
      credentialRedaction: 'locked_on',
      piiDetection: 'locked_on',
      sensitiveDataMasking: 'locked_on',
      defaultDeny: 'locked_on',
      promptResponseLogging: 'metadata_only_enforced',
    },
  };
}

const EDITABLE_KEYS = ['promptResponseLogging', 'logRetentionDays', 'auditAccessControl', 'mfaPolicy'] as const;
const LOCKED_KEYS = ['credentialRedaction', 'piiDetection', 'sensitiveDataMasking', 'defaultDeny', 'auditIntegrityStatus', 'auditLastVerifiedAt', 'auditSealedEvents', 'auditChainHash'];

export function updateSettings(db: AppDatabase, audit: AuditService, input: Record<string, unknown>, actor: string): ConsoleSettingsView {
  for (const key of Object.keys(input)) {
    if (LOCKED_KEYS.includes(key)) {
      throw badRequest('SECURITY_CONTROL_LOCKED', `${key} is enforced by the gateway security baseline and cannot be changed from the console.`);
    }
    if (!(EDITABLE_KEYS as readonly string[]).includes(key)) {
      throw badRequest('UNKNOWN_SETTING', `Setting ${key} is not recognized.`);
    }
  }
  if (input.promptResponseLogging !== undefined) {
    if (!['off', 'metadata', 'full'].includes(String(input.promptResponseLogging))) throw badRequest('INVALID_SETTING', 'promptResponseLogging must be off, metadata or full.');
    if (input.promptResponseLogging === 'full') {
      throw badRequest('FULL_CONTENT_LOGGING_UNAVAILABLE', 'Full prompt/response persistence is intentionally not implemented in V1.0 RC. Use metadata-only evidence or off.');
    }
  }
  if (input.logRetentionDays !== undefined && ![30, 90, 180, 365].includes(Number(input.logRetentionDays))) {
    throw badRequest('INVALID_SETTING', 'logRetentionDays must be one of 30, 90, 180 or 365.');
  }
  if (input.auditAccessControl !== undefined && !['security_team', 'least_privilege', 'all_admins'].includes(String(input.auditAccessControl))) {
    throw badRequest('INVALID_SETTING', 'auditAccessControl is invalid.');
  }
  if (input.mfaPolicy !== undefined && !['optional', 'required_privileged', 'required_all'].includes(String(input.mfaPolicy))) {
    throw badRequest('INVALID_SETTING', 'mfaPolicy must be one of optional, required_privileged or required_all.');
  }
  const changes: string[] = [];
  const now = new Date().toISOString();
  db.tx(() => {
    for (const [key, value] of Object.entries(input)) {
      const normalized = key === 'logRetentionDays' ? Number(value) : value;
      db.run(
        `INSERT INTO settings (key, value_json, updated_at, updated_by) VALUES (?, ?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
        key,
        JSON.stringify(normalized),
        now,
        actor,
      );
      changes.push(`${key}=${JSON.stringify(normalized)}`);
    }
    audit.append({
      event_type: 'settings.updated',
      stage: 'system',
      action: 'Settings updated',
      summary: `${actor} updated local settings: ${changes.join(', ') || '(no changes)'}.`,
      outcome: 'success',
      actor,
      metadata_json: JSON.stringify({ changes }),
    });
  });
  return readSettings(db);
}

export function listSystemSettings(db: AppDatabase): Array<{ key: string; value: unknown; updatedAt: string; updatedBy: string | null }> {
  return db.all<{ key: string; value_json: string; updated_at: string; updated_by: string | null }>('SELECT key, value_json, updated_at, updated_by FROM settings ORDER BY key').map((row) => ({
    key: row.key,
    value: parseJson(row.value_json, null),
    updatedAt: row.updated_at,
    updatedBy: row.updated_by,
  }));
}
