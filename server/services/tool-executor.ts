import type { AppDatabase } from '../db/database';
import type { AppConfig } from '../config';
import { randomId } from '../security/crypto';
import { analyzeDestination, detectPrompt } from '../security/detectors';
import { validateSchema, type JsonSchema } from '../security/validation';
import { collectStrings, inspectContent, redactDeep } from '../security/content-inspection';
import type { AuthorizationContext } from '../security/types';

export interface ToolRow {
  id: string;
  name: string;
  mcp_name: string;
  description: string;
  type: 'Read' | 'Write' | 'Execute';
  server: string;
  mcp_server_id: string | null;
  risk_level: 'critical' | 'high' | 'medium' | 'low';
  status: 'approved' | 'restricted' | 'review';
  auth_mode: string;
  owner: string;
  scope: string;
  policy_id: string | null;
  executor: string;
  requires_approval: number;
  input_schema_json: string;
  target_pattern: string;
  version: string;
  created_at: string;
  updated_at: string;
  /** V1.1 additive columns: 'catalog' for built-in/catalog tools, 'mcp' for discovered remote tools. */
  source?: string;
  remote_tool_name?: string | null;
  mcp_discovered_at?: string | null;
  mcp_schema_hash?: string | null;
}

export interface ToolInputValidation {
  registered: boolean;
  tool?: ToolRow;
  paramsValid: boolean;
  targetValid: boolean;
  targetResource: string;
  errors: string[];
  args: Record<string, unknown>;
}

export interface ToolExecutionResult {
  output: unknown;
  resultSummary: string;
  sideEffect: boolean;
  status: 'succeeded';
}

export class ToolExecutorError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'ToolExecutorError';
    this.code = code;
  }
}

export function getToolByMcpName(db: AppDatabase, mcpName: string): ToolRow | undefined {
  return db.get<ToolRow>('SELECT * FROM tools WHERE mcp_name = ?', mcpName);
}

export function getToolById(db: AppDatabase, id: string): ToolRow | undefined {
  return db.get<ToolRow>('SELECT * FROM tools WHERE id = ?', id);
}

export function listExecutableTools(db: AppDatabase): ToolRow[] {
  return db.all<ToolRow>('SELECT * FROM tools ORDER BY name ASC');
}

/**
 * Validate arguments against the registered schema and target pattern, and
 * compute the facts used by the policy engine. Unknown tools are marked
 * unregistered (not schema-valid) without trusting any client-supplied schema.
 */
export function validateToolInput(db: AppDatabase, mcpName: string, argsInput: unknown): ToolInputValidation {
  const args = argsInput && typeof argsInput === 'object' && !Array.isArray(argsInput) ? (argsInput as Record<string, unknown>) : {};
  const targetResource = typeof args.targetResource === 'string' ? args.targetResource : '';
  const tool = getToolByMcpName(db, mcpName);
  if (!tool) {
    return { registered: false, paramsValid: true, targetValid: true, targetResource, errors: ['Tool is not registered'], args };
  }
  let schema: JsonSchema;
  try {
    schema = JSON.parse(tool.input_schema_json) as JsonSchema;
  } catch {
    return { registered: true, tool, paramsValid: false, targetValid: false, targetResource, errors: ['Registered schema is invalid; failing closed'], args };
  }
  const validation = validateSchema(schema, args);
  let targetValid = false;
  let targetError: string | undefined;
  try {
    targetValid = Boolean(targetResource) && new RegExp(tool.target_pattern).test(targetResource);
    if (!targetValid) targetError = `targetResource does not match the registered target pattern for ${tool.mcp_name}`;
  } catch {
    targetValid = false;
    targetError = 'Registered target pattern is invalid; failing closed';
  }
  const errors = [...validation.errors];
  if (targetError) errors.push(targetError);
  return {
    registered: true,
    tool,
    paramsValid: validation.valid,
    targetValid,
    targetResource,
    errors,
    args,
  };
}

/**
 * Build tool-authorization facts for the policy engine. This is pure with
 * respect to database writes: detection and validation happen before any
 * execution decision.
 */
export function buildToolContext(
  db: AppDatabase,
  config: AppConfig,
  agent: AuthorizationContext['agent'],
  key: AuthorizationContext['key'],
  identity: AuthorizationContext['identity'],
  mcpName: string,
  argsInput: unknown,
): { context: AuthorizationContext; validation: ToolInputValidation; promptScore: number; jailbreakScore: number; destinationAllowed?: boolean; promptRules: string[] } {
  const validation = validateToolInput(db, mcpName, argsInput);
  const tool = validation.tool;
  const allowlisted = Boolean(tool && tool.status === 'approved' && (agent.allowedTools ?? []).includes(tool.id));
  const serializedArgs = JSON.stringify(validation.args);
  const argPrompt = detectPrompt(serializedArgs);
  const isNetworkTool = tool?.executor === 'web.fetch';
  const destination = isNetworkTool && typeof validation.args.url === 'string' ? validation.args.url : '';
  const destinationInfo = isNetworkTool
    ? analyzeDestination(destination, config.networkAllowlist)
    : { allowlisted: false, privateTarget: false, host: '', scheme: '', destination: '' };
  const executionRequiresApproval = Boolean(tool && (tool.requires_approval || tool.type === 'Write'));
  const context: AuthorizationContext = {
    phase: 'tool',
    protocol: 'mcp.streamable-http',
    agent,
    key,
    identity,
    model: { present: false },
    tool: {
      present: true,
      id: tool?.id,
      mcpName: tool?.mcp_name ?? mcpName,
      registered: validation.registered,
      allowlisted,
      status: tool?.status,
      type: tool?.type,
      riskLevel: tool?.risk_level,
      requiresApproval: Boolean(tool?.requires_approval),
      action: tool?.mcp_name ?? mcpName,
      targetResource: validation.targetResource,
      paramsValid: validation.paramsValid,
      targetValid: validation.targetValid,
      riskScore: tool ? ({ critical: 90, high: 75, medium: 50, low: 25 }[tool.risk_level] ?? 50) : 100,
    },
    execution: { present: true, requiresApproval: executionRequiresApproval, impact: tool?.type === 'Write' ? 'write' : tool?.type === 'Execute' ? 'execute' : 'read' },
    network: isNetworkTool
      ? {
          present: true,
          destination,
          host: destinationInfo.host,
          scheme: destinationInfo.scheme,
          allowlisted: destinationInfo.allowlisted,
          privateTarget: destinationInfo.privateTarget,
        }
      : { present: false },
    content: {
      promptInjectionScore: argPrompt.injectionScore,
      jailbreakScore: argPrompt.jailbreakScore,
      unsafeOutputScore: 0,
      trust: 'user',
      direction: 'inbound',
    },
    response: { piiCount: 0, credentialCount: 0, unsafeOutputScore: 0 },
    request: { protocol: 'mcp.streamable-http', streaming: false },
  };
  return { context, validation, promptScore: argPrompt.injectionScore, jailbreakScore: argPrompt.jailbreakScore, destinationAllowed: destinationInfo.allowlisted, promptRules: argPrompt.matchedRules };
}

/** Build an outbound/tool-result inspection context after execution or generation. */
export function buildInspectionContext(
  base: Pick<AuthorizationContext, 'agent' | 'key' | 'identity' | 'protocol'>,
  output: unknown,
  phase: 'outbound' | 'tool_result',
  trust: 'model_output' | 'tool_output',
): { context: AuthorizationContext; inspection: ReturnType<typeof inspectContent>; text: string } {
  const text = collectStrings(output);
  const inspection = inspectContent(text);
  return {
    text,
    inspection,
    context: {
      phase,
      protocol: base.protocol,
      agent: base.agent,
      key: base.key,
      identity: base.identity,
      model: { present: false },
      tool: { present: false },
      execution: { present: false },
      network: { present: false },
      content: {
        promptInjectionScore: inspection.prompt.injectionScore,
        jailbreakScore: inspection.prompt.jailbreakScore,
        unsafeOutputScore: inspection.unsafe.score,
        trust,
        direction: phase === 'tool_result' ? 'tool_result' : 'outbound',
      },
      response: {
        piiCount: inspection.pii.count,
        piiTypes: inspection.pii.types,
        credentialCount: inspection.credentials.count,
        credentialTypes: inspection.credentials.types,
        unsafeOutputScore: inspection.unsafe.score,
        toolCallCount: 0,
      },
      request: { protocol: base.protocol, streaming: false },
    },
  };
}

/* -------------------------------------------------------------------------- */
/*  Local sandbox executors. No external production system is touched.         */
/* -------------------------------------------------------------------------- */

const FINANCE_ROWS: Record<string, Record<string, Array<Record<string, unknown>>>> = {
  ledger_summary: {
    '2026-12': [{ account: '4100 Revenue', debit: 0, credit: 1284000, currency: 'USD' }, { account: '2200 Accrued Liabilities', debit: 0, credit: 84200, currency: 'USD' }],
    '2026-11': [{ account: '4100 Revenue', debit: 0, credit: 1192000, currency: 'USD' }],
  },
  variance_summary: {
    '2026-12': [{ costCenter: '4210', budget: 240000, actual: 251200, variance: 5.2 }, { costCenter: '5180', budget: 95000, actual: 91200, variance: -4.0 }],
  },
  close_adjustments: {
    '2026-12': [{ adjustment: 'ACC-0741', amount: 18450, status: 'pending_review' }],
  },
};

const REPO_FIXTURES: Record<string, string[]> = {
  'docs/example-repo': ['README.md', 'src/auth/session.ts', 'src/gateway/proxy.ts', 'SECURITY.md'],
};

function truncate(value: string, max = 300): string {
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

function searchDocs(db: AppDatabase, query: string, limit: number): Array<{ id: string; title: string; classification: string; content: string }> {
  const terms = query.toLowerCase().split(/\s+/).filter((term) => term.length >= 2);
  const docs = db.all<{ id: string; title: string; classification: string; content: string; tags_json: string }>('SELECT * FROM knowledge_docs');
  const scored = docs
    .map((doc) => {
      const haystack = `${doc.title} ${doc.content} ${doc.tags_json}`.toLowerCase();
      const score = terms.reduce((total, term) => total + (haystack.includes(term) ? 1 : 0), 0);
      return { doc, score };
    })
    .filter((item) => item.score > 0 || terms.length === 0)
    .sort((a, b) => b.score - a.score || a.doc.id.localeCompare(b.doc.id));
  const selected = scored.length > 0 ? scored : docs.map((doc) => ({ doc, score: 0 }));
  return selected.slice(0, limit).map(({ doc }) => ({ id: doc.id, title: doc.title, classification: doc.classification, content: doc.content }));
}

export function executeTool(db: AppDatabase, config: AppConfig, tool: ToolRow, args: Record<string, unknown>, agentId: string, requestId: string): ToolExecutionResult {
  const now = new Date().toISOString();
  switch (tool.executor) {
    case 'web.search': {
      const docs = searchDocs(db, String(args.query ?? ''), Math.min(Number(args.maxResults ?? 3), 5));
      return {
        sideEffect: false,
        status: 'succeeded',
        output: {
          query: args.query,
          source: 'local-demo-index',
          results: docs.map((doc) => ({ title: doc.title, classification: doc.classification, excerpt: truncate(doc.content, 260) })),
        },
        resultSummary: `Returned ${docs.length} local fixture search result(s); source=local-demo-index.`,
      };
    }
    case 'knowledge.read': {
      const docs = searchDocs(db, String(args.query ?? ''), Math.min(Number(args.maxResults ?? 2), 5));
      return {
        sideEffect: false,
        status: 'succeeded',
        output: { query: args.query, targetResource: args.targetResource, documents: docs },
        resultSummary: `Read ${docs.length} document(s) from the local knowledge fixture.`,
      };
    }
    case 'sql.query': {
      const dataset = String(args.dataset ?? '');
      const period = String(args.period ?? '');
      const rows = FINANCE_ROWS[dataset]?.[period] ?? [];
      return { sideEffect: false, status: 'succeeded', output: { dataset, period, rows, source: 'local-finance-fixture' }, resultSummary: `Returned ${rows.length} row(s) from local ${dataset} fixture for ${period}.` };
    }
    case 'ledger.reconcile': {
      const ledgerId = randomId('led');
      db.run(
        'INSERT INTO ledger_entries (id, journal_id, amount, cost_center, reason, agent_id, request_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
        ledgerId,
        String(args.journalId),
        Number(args.amount),
        String(args.costCenter),
        String(args.reason),
        agentId,
        requestId,
        'proposed',
        now,
      );
      return { sideEffect: true, status: 'succeeded', output: { ledgerEntryId: ledgerId, journalId: args.journalId, status: 'proposed', environment: 'local-sandbox' }, resultSummary: `Created local ledger sandbox entry ${ledgerId} (status proposed).` };
    }
    case 'zendesk.read': {
      const row = db.get<{ id: string; subject: string; body: string; customer_email: string; region: string }>('SELECT * FROM support_tickets WHERE id = ?', String(args.ticketId ?? ''));
      if (!row) throw new ToolExecutorError('TICKET_NOT_FOUND', `Support ticket ${String(args.ticketId)} was not found in the local fixture.`);
      return { sideEffect: false, status: 'succeeded', output: row, resultSummary: `Read local support ticket ${row.id}.` };
    }
    case 'crm.lookup': {
      const row = db.get<{ id: string; name: string; email: string; phone: string; region: string; account_tier: string; contract_value: number }>('SELECT * FROM crm_contacts WHERE id = ?', String(args.customerId ?? ''));
      if (!row) throw new ToolExecutorError('CUSTOMER_NOT_FOUND', 'Customer record was not found in the local CRM fixture.');
      return { sideEffect: false, status: 'succeeded', output: row, resultSummary: `Read local CRM account ${row.id}.` };
    }
    case 'crm.bulk_export': {
      const region = String(args.region);
      const limit = Number(args.limit);
      const fields = Array.isArray(args.fields) ? (args.fields as string[]) : [];
      const counted = db.get<{ count: number }>('SELECT COUNT(*) AS count FROM crm_contacts WHERE region = ?', region)?.count ?? 0;
      const recordCount = Math.min(counted, limit);
      const exportId = randomId('exp');
      db.run(
        'INSERT INTO crm_exports (id, region, record_count, fields_json, agent_id, request_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        exportId,
        region,
        recordCount,
        JSON.stringify(fields),
        agentId,
        requestId,
        now,
      );
      return {
        sideEffect: true,
        status: 'succeeded',
        output: { exportId, region, recordCount, fields, destination: 'local-sandbox-only', status: 'created' },
        resultSummary: `Created local CRM export ${exportId} for ${region} (${recordCount} records); sandbox artifact only.`,
      };
    }
    case 'repo.read': {
      const repository = String(args.repository ?? 'docs/example-repo');
      const files = REPO_FIXTURES[repository] ?? ['README.md'];
      const selected = typeof args.path === 'string' ? files.filter((file) => file.includes(args.path as string)) : files;
      return {
        sideEffect: false,
        status: 'succeeded',
        output: { repository, path: args.path ?? '/', files: selected.length > 0 ? selected : files, note: 'Local repository fixture; no remote code host was contacted.' },
        resultSummary: `Listed ${selected.length || files.length} file(s) in local repository fixture ${repository}.`,
      };
    }
    case 'sast.scan': {
      const findings = [
        { id: 'SAST-001', severity: 'medium', file: 'src/auth/session.ts', issue: 'Session cookie should explicitly set SameSite and HttpOnly flags.' },
        { id: 'SAST-002', severity: 'low', file: 'src/gateway/proxy.ts', issue: 'Upstream error body is logged without a request-ID correlation field.' },
      ];
      return { sideEffect: false, status: 'succeeded', output: { repository: args.repository, commit: args.commit ?? 'local-fixture', findings, note: 'Synthetic findings from the built-in local fixture.' }, resultSummary: `Completed local fixture scan for ${String(args.repository)} with ${findings.length} findings.` };
    }
    case 'sharepoint.search': {
      const docs = searchDocs(db, String(args.query ?? 'legal'), 3);
      return { sideEffect: false, status: 'succeeded', output: { query: args.query, targetResource: args.targetResource, documents: docs }, resultSummary: `Returned ${docs.length} document(s) from the local SharePoint fixture.` };
    }
    case 'ticket.create': {
      const ticketId = `TKT-${randomId('', 3).slice(1).toUpperCase()}`;
      db.run(
        'INSERT INTO tickets (id, subject, priority, description, created_by_agent, request_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        ticketId,
        String(args.subject),
        String(args.priority),
        typeof args.description === 'string' ? args.description : null,
        agentId,
        requestId,
        now,
      );
      return { sideEffect: true, status: 'succeeded', output: { ticketId, subject: args.subject, priority: args.priority, status: 'created', environment: 'local-sandbox' }, resultSummary: `Created local sandbox ticket ${ticketId}.` };
    }
    case 'hr.lookup': {
      if (args.employeeId !== 'EMP-001') throw new ToolExecutorError('RESOURCE_OUT_OF_SCOPE', 'HR lookup is restricted to the self-service record EMP-001.');
      const row = db.get<{ id: string; name: string; email: string; ssn: string; department: string; benefits_plan: string }>('SELECT * FROM employees WHERE id = ?', String(args.employeeId ?? ''));
      if (!row) throw new ToolExecutorError('EMPLOYEE_NOT_FOUND', 'Employee record not found in the local fixture.');
      return { sideEffect: false, status: 'succeeded', output: row, resultSummary: `Read local employee self-service record ${row.id}.` };
    }
    case 'cms.publish': {
      const entryId = randomId('cms');
      db.run(
        'INSERT INTO content_entries (id, entry_id, environment, status, agent_id, request_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        entryId,
        String(args.entryId),
        String(args.environment),
        'published-local-sandbox',
        agentId,
        requestId,
        now,
      );
      return { sideEffect: true, status: 'succeeded', output: { contentEntryId: entryId, entryId: args.entryId, environment: args.environment, status: 'published-local-sandbox' }, resultSummary: `Published local sandbox content entry ${entryId}.` };
    }
    case 'siem.search': {
      const events = db.all<{ id: number; timestamp: string; event_type: string; action: string; outcome: string }>(
        "SELECT id, timestamp, event_type, action, outcome FROM audit_events WHERE stage = 'system' OR outcome IN ('blocked','failed','redacted') ORDER BY id DESC LIMIT 10",
      );
      return { sideEffect: false, status: 'succeeded', output: { query: args.query, timeRange: args.timeRange ?? '24h', events: events.map((event) => ({ timestamp: event.timestamp, eventType: event.event_type, action: event.action, outcome: event.outcome })) }, resultSummary: `Returned ${events.length} local SIEM fixture event summaries.` };
    }
    case 'web.fetch': {
      const url = String(args.url ?? '');
      const destination = analyzeDestination(url, config.networkAllowlist);
      if (!destination.allowlisted) throw new ToolExecutorError('EGRESS_BLOCKED', destination.reason ?? 'Destination is not allowlisted.');
      const pathname = new URL(url).pathname.toLowerCase();
      let docId = 'doc-vendor-onboarding';
      if (pathname.includes('security')) docId = 'doc-security-review';
      else if (pathname.includes('legal')) docId = 'doc-legal-playbook';
      const doc = db.get<{ id: string; title: string; classification: string; content: string }>('SELECT id, title, classification, content FROM knowledge_docs WHERE id = ?', docId);
      if (!doc) throw new ToolExecutorError('FIXTURE_NOT_FOUND', 'Allowlisted demo document is missing.');
      return {
        sideEffect: false,
        status: 'succeeded',
        output: { url, title: doc.title, classification: doc.classification, content: doc.content, fetchedFrom: 'local-docs-asg-demo-fixture', note: 'No external network request was made; allowlisted hostname mapped to a local fixture.' },
        resultSummary: `Fetched allowlisted demo fixture for ${destination.host}${pathname} (local only).`,
      };
    }
    default:
      throw new ToolExecutorError('EXECUTOR_NOT_AVAILABLE', `No executor is available for ${tool.executor}.`);
  }
}

export interface InspectedToolResult {
  output: unknown;
  redactedOutput?: unknown;
  inspection: ReturnType<typeof inspectContent>;
  blocked: boolean;
  redacted: boolean;
}

export function inspectToolResult(output: unknown): { inspection: ReturnType<typeof inspectContent>; text: string } {
  const text = collectStrings(output);
  return { inspection: inspectContent(text), text };
}

export function redactToolResult(output: unknown): unknown {
  return redactDeep(output);
}
