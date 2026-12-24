import { createHash } from 'node:crypto';
import { detectCredentials, detectPii } from './detectors';

export interface JsonSchema {
  type?: 'object' | 'array' | 'string' | 'number' | 'integer' | 'boolean';
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean;
  enum?: unknown[];
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  items?: JsonSchema;
  minItems?: number;
  maxItems?: number;
  description?: string;
}

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

function checkUnsafeKeys(value: unknown, path: string, errors: string[]): void {
  if (Array.isArray(value)) {
    value.forEach((item, index) => checkUnsafeKeys(item, `${path}[${index}]`, errors));
    return;
  }
  if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) {
      if (UNSAFE_KEYS.has(key)) {
        errors.push(`${path}.${key}: forbidden key`);
        continue;
      }
      checkUnsafeKeys((value as Record<string, unknown>)[key], `${path}.${key}`, errors);
    }
  }
}

export function validateSchema(schema: JsonSchema, value: unknown, path = '$', errors: string[] = []): ValidationResult {
  checkUnsafeKeys(value, path, errors);
  if (schema.type) {
    const actual = Array.isArray(value) ? 'array' : value === null ? 'null' : typeof value;
    const typeOk =
      schema.type === 'integer'
        ? typeof value === 'number' && Number.isInteger(value)
        : schema.type === actual;
    if (!typeOk) {
      errors.push(`${path}: expected ${schema.type}, received ${actual}`);
      return { valid: errors.length === 0, errors };
    }
  }
  if (schema.enum && !schema.enum.includes(value)) {
    errors.push(`${path}: must be one of ${schema.enum.map((item) => JSON.stringify(item)).join(', ')}`);
  }
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${path}: shorter than ${schema.minLength}`);
    if (schema.maxLength !== undefined && value.length > schema.maxLength) errors.push(`${path}: longer than ${schema.maxLength}`);
    if (schema.pattern) {
      let regex: RegExp;
      try {
        regex = new RegExp(schema.pattern);
      } catch {
        errors.push(`${path}: invalid schema pattern`);
        return { valid: false, errors };
      }
      if (!regex.test(value)) errors.push(`${path}: does not match allowed pattern`);
    }
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) errors.push(`${path}: below minimum ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) errors.push(`${path}: above maximum ${schema.maximum}`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errors.push(`${path}: fewer than ${schema.minItems} items`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) errors.push(`${path}: more than ${schema.maxItems} items`);
    if (schema.items) value.forEach((item, index) => validateSchema(schema.items as JsonSchema, item, `${path}[${index}]`, errors));
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const record = value as Record<string, unknown>;
    for (const requiredKey of schema.required ?? []) {
      if (!(requiredKey in record) || record[requiredKey] === undefined) errors.push(`${path}.${requiredKey}: required field is missing`);
    }
    if (schema.properties) {
      for (const [key, childValue] of Object.entries(record)) {
        const childSchema = schema.properties[key];
        if (!childSchema) {
          if (schema.additionalProperties === false) errors.push(`${path}.${key}: unexpected parameter`);
          continue;
        }
        validateSchema(childSchema, childValue, `${path}.${key}`, errors);
      }
    }
  }
  return { valid: errors.length === 0, errors };
}

/** Deterministic JSON: object keys sorted recursively, array order preserved. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(',')}}`;
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function computeParameterDigest(toolName: string, args: unknown): string {
  return `sha256:${sha256Hex(canonicalJson({ tool: toolName, args }))}`;
}

function redactString(value: string): string {
  const creds = detectCredentials(value);
  const pii = detectPii(creds.redactedText);
  return pii.redactedText;
}

/** Returns a structure safe for persistence/logs: credential and PII values are masked. */
export function redactForStorage(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[TRUNCATED]';
  if (typeof value === 'string') return redactString(value.length > 600 ? `${value.slice(0, 600)}…` : value);
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) return value;
  if (Array.isArray(value)) return value.slice(0, 50).map((item) => redactForStorage(item, depth + 1));
  if (value && typeof value === 'object') {
    const output: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>).slice(0, 60)) {
      if (UNSAFE_KEYS.has(key)) continue;
      if (/password|secret|token|apikey|api_key|authorization|credential/i.test(key)) {
        output[key] = '[REDACTED]';
      } else {
        output[key] = redactForStorage(child, depth + 1);
      }
    }
    return output;
  }
  return '[UNSERIALIZABLE]';
}

export function buildParameterSummary(args: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    if (key === 'targetResource' || UNSAFE_KEYS.has(key)) continue;
    let rendered: string;
    if (typeof value === 'string') rendered = redactString(value).slice(0, 90);
    else if (Array.isArray(value)) rendered = JSON.stringify(redactForStorage(value.slice(0, 8)));
    else rendered = redactForStorage(value) as string;
    parts.push(`${key} = ${rendered}`);
  }
  return parts.join(' · ').slice(0, 420) || '(no additional parameters)';
}
