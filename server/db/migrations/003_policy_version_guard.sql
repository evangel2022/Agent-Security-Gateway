-- Policy version snapshots are immutable except for the current-version marker.
CREATE TRIGGER IF NOT EXISTS policy_versions_immutable_update
BEFORE UPDATE ON policy_versions
WHEN
  OLD.policy_id IS NOT NEW.policy_id OR
  OLD.version IS NOT NEW.version OR
  OLD.snapshot_json IS NOT NEW.snapshot_json OR
  OLD.summary IS NOT NEW.summary OR
  OLD.author IS NOT NEW.author OR
  OLD.published_at IS NOT NEW.published_at
BEGIN
  SELECT RAISE(ABORT, 'policy_versions is immutable: only is_current may change');
END;
