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



-- PostgreSQL append-only enforcement (equivalent to the SQLite RAISE(ABORT) triggers).
CREATE OR REPLACE FUNCTION asg_audit_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only: % is not permitted', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events FOR EACH ROW EXECUTE FUNCTION asg_audit_append_only();
DROP TRIGGER IF EXISTS audit_events_no_delete ON audit_events;
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION asg_audit_append_only();

CREATE OR REPLACE FUNCTION asg_policy_versions_no_delete() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'policy_versions is immutable: DELETE is not permitted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS policy_versions_no_delete ON policy_versions;
CREATE TRIGGER policy_versions_no_delete BEFORE DELETE ON policy_versions FOR EACH ROW EXECUTE FUNCTION asg_policy_versions_no_delete();

CREATE OR REPLACE FUNCTION asg_policy_versions_immutable_update() RETURNS trigger AS $$
BEGIN
  IF OLD.policy_id IS DISTINCT FROM NEW.policy_id
     OR OLD.version IS DISTINCT FROM NEW.version
     OR OLD.snapshot_json IS DISTINCT FROM NEW.snapshot_json
     OR OLD.summary IS DISTINCT FROM NEW.summary
     OR OLD.author IS DISTINCT FROM NEW.author
     OR OLD.published_at IS DISTINCT FROM NEW.published_at THEN
    RAISE EXCEPTION 'policy_versions is immutable: only is_current may change';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS policy_versions_immutable_update ON policy_versions;
CREATE TRIGGER policy_versions_immutable_update BEFORE UPDATE ON policy_versions FOR EACH ROW EXECUTE FUNCTION asg_policy_versions_immutable_update();

