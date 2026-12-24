import { detectCredentials, detectPii, detectPrompt, detectUnsafeOutput } from './detectors';
import type { CredentialDetection, PiiDetection, PromptDetection, UnsafeOutputDetection } from './types';

export interface ContentInspection {
  text: string;
  prompt: PromptDetection;
  credentials: CredentialDetection;
  pii: PiiDetection;
  unsafe: UnsafeOutputDetection;
}

export function inspectContent(text: string): ContentInspection {
  const prompt = detectPrompt(text);
  const credentials = detectCredentials(text);
  const pii = detectPii(text);
  const unsafe = detectUnsafeOutput(text);
  return { text, prompt, credentials, pii, unsafe };
}

export function redactContent(text: string): string {
  return detectPii(detectCredentials(text).redactedText).redactedText;
}

/** Extract only string values from a tool output/response for inspection. */
export function collectStrings(value: unknown, maxChars = 200_000): string {
  const parts: string[] = [];
  let length = 0;
  const walk = (item: unknown, depth: number): void => {
    if (length >= maxChars || depth > 8) return;
    if (typeof item === 'string') {
      parts.push(item);
      length += item.length;
    } else if (Array.isArray(item)) {
      for (const child of item) walk(child, depth + 1);
    } else if (item && typeof item === 'object') {
      for (const child of Object.values(item as Record<string, unknown>)) walk(child, depth + 1);
    }
  };
  walk(value, 0);
  return parts.join('\n').slice(0, maxChars);
}

export function redactDeep(value: unknown): unknown {
  if (typeof value === 'string') return redactContent(value);
  if (Array.isArray(value)) return value.map((item) => redactDeep(item));
  if (value && typeof value === 'object') {
    const output: Record<string, unknown> = {};
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      output[key] = redactDeep(child);
    }
    return output;
  }
  return value;
}
