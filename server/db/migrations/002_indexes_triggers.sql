-- Indexes, audit append-only enforcement and token-revocation helpers.

CREATE INDEX IF NOT EXISTS idx_requests_timestamp ON requests(timestamp);
CREATE INDEX IF NOT EXISTS idx_requests_agent ON requests(agent_id);
CREATE INDEX IF NOT EXISTS idx_requests_trace ON requests(trace_id);
CREATE INDEX IF NOT EXISTS idx_decisions_request ON decisions(request_id);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_request ON audit_events(request_id);
CREATE INDEX IF NOT EXISTS idx_audit_trace ON audit_events(trace_id);
CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_events(incident_id);
CREATE INDEX IF NOT EXISTS idx_threats_request ON threats(request_id);
CREATE INDEX IF NOT EXISTS idx_threats_incident ON threats(incident_id);
CREATE INDEX IF NOT EXISTS idx_threats_timestamp ON threats(timestamp);
CREATE INDEX IF NOT EXISTS idx_policy_hits_policy ON policy_hits(policy_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_policy_hits_request ON policy_hits(request_id);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_approvals_agent ON approvals(agent_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_agent ON api_keys(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_tool_executions_agent ON tool_executions(agent_id, started_at);
CREATE INDEX IF NOT EXISTS idx_tool_executions_approval ON tool_executions(approval_id);
CREATE INDEX IF NOT EXISTS idx_incident_notes_incident ON incident_notes(incident_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expiry ON admin_sessions(expires_at);

-- Audit evidence is append-only at the database layer. Corrections are new events.
CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is not permitted');
END;

-- Policy versions are immutable snapshots. Only the is_current marker may change.
CREATE TRIGGER IF NOT EXISTS policy_versions_no_delete
BEFORE DELETE ON policy_versions
BEGIN
  SELECT RAISE(ABORT, 'policy_versions is immutable: DELETE is not permitted');
END;
