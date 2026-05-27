-- Watcher Security Module schema
-- Idempotent: safe to run on every module enable.
-- Mirrors modules-custom/watcher-security/database/schema.ts

CREATE TABLE IF NOT EXISTS watcher_incidents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id TEXT NOT NULL,
  title TEXT NOT NULL,
  attack_type TEXT NOT NULL CHECK (attack_type IN (
    'phishing', 'bec', 'malware', 'ransomware', 'resource_exhaustion',
    'dos', 'ddos', 'mitm', 'brute_force', 'rogue_ap',
    'sql_injection', 'api_breach', 'insider_threat'
  )),
  systems_hit TEXT[] NOT NULL DEFAULT '{}',
  data_sensitivity INTEGER NOT NULL CHECK (data_sensitivity BETWEEN 1 AND 5),
  attack_type_weight INTEGER NOT NULL CHECK (attack_type_weight BETWEEN 1 AND 5),
  severity_score INTEGER NOT NULL CHECK (severity_score BETWEEN 3 AND 13),
  severity_level TEXT NOT NULL CHECK (severity_level IN ('low', 'medium', 'high', 'critical')),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'contained', 'eradicated', 'recovered', 'closed')),
  recommended_playbook_id UUID,
  notes TEXT,
  debrief_text TEXT,
  step_completions JSONB NOT NULL DEFAULT '{}'::jsonb,
  status_history JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE watcher_incidents ADD COLUMN IF NOT EXISTS debrief_text TEXT;
ALTER TABLE watcher_incidents ADD COLUMN IF NOT EXISTS step_completions JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE watcher_incidents ADD COLUMN IF NOT EXISTS status_history JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_watcher_incidents_user_created ON watcher_incidents(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_watcher_incidents_user_status ON watcher_incidents(user_id, status);
CREATE INDEX IF NOT EXISTS idx_watcher_incidents_user_attack ON watcher_incidents(user_id, attack_type);
CREATE INDEX IF NOT EXISTS idx_watcher_incidents_user_severity ON watcher_incidents(user_id, severity_level);

ALTER TABLE watcher_incidents ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS watcher_incidents_rls_select ON watcher_incidents;
CREATE POLICY watcher_incidents_rls_select ON watcher_incidents FOR SELECT
  USING (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_incidents_rls_insert ON watcher_incidents;
CREATE POLICY watcher_incidents_rls_insert ON watcher_incidents FOR INSERT
  WITH CHECK (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_incidents_rls_update ON watcher_incidents;
CREATE POLICY watcher_incidents_rls_update ON watcher_incidents FOR UPDATE
  USING (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_incidents_rls_delete ON watcher_incidents;
CREATE POLICY watcher_incidents_rls_delete ON watcher_incidents FOR DELETE
  USING (user_id = (SELECT current_setting('app.current_user_id')));

-- User-created custom playbooks (pre-built ones are static in the app)
CREATE TABLE IF NOT EXISTS watcher_playbooks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  attack_type TEXT NOT NULL CHECK (attack_type IN (
    'phishing', 'bec', 'malware', 'ransomware', 'resource_exhaustion',
    'dos', 'ddos', 'mitm', 'brute_force', 'rogue_ap',
    'sql_injection', 'api_breach', 'insider_threat'
  )),
  detection_steps JSONB NOT NULL DEFAULT '[]',
  containment_steps JSONB NOT NULL DEFAULT '[]',
  eradication_steps JSONB NOT NULL DEFAULT '[]',
  recovery_steps JSONB NOT NULL DEFAULT '[]',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_watcher_playbooks_user_created ON watcher_playbooks(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_watcher_playbooks_user_attack ON watcher_playbooks(user_id, attack_type);

ALTER TABLE watcher_playbooks ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS watcher_playbooks_rls_select ON watcher_playbooks;
CREATE POLICY watcher_playbooks_rls_select ON watcher_playbooks FOR SELECT
  USING (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_playbooks_rls_insert ON watcher_playbooks;
CREATE POLICY watcher_playbooks_rls_insert ON watcher_playbooks FOR INSERT
  WITH CHECK (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_playbooks_rls_update ON watcher_playbooks;
CREATE POLICY watcher_playbooks_rls_update ON watcher_playbooks FOR UPDATE
  USING (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_playbooks_rls_delete ON watcher_playbooks;
CREATE POLICY watcher_playbooks_rls_delete ON watcher_playbooks FOR DELETE
  USING (user_id = (SELECT current_setting('app.current_user_id')));

-- Evidence log entries (linked to incidents or standalone)
CREATE TABLE IF NOT EXISTS watcher_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id TEXT NOT NULL,
  incident_id UUID REFERENCES watcher_incidents(id) ON DELETE SET NULL,
  evidence_type TEXT NOT NULL CHECK (evidence_type IN (
    'terminal_output', 'ip_address', 'file_hash', 'file_upload', 'other'
  )),
  content TEXT,
  file_name TEXT,
  file_bucket TEXT,
  notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_watcher_evidence_user_created ON watcher_evidence(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_watcher_evidence_incident ON watcher_evidence(incident_id);
CREATE INDEX IF NOT EXISTS idx_watcher_evidence_user_type ON watcher_evidence(user_id, evidence_type);

ALTER TABLE watcher_evidence ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS watcher_evidence_rls_select ON watcher_evidence;
CREATE POLICY watcher_evidence_rls_select ON watcher_evidence FOR SELECT
  USING (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_evidence_rls_insert ON watcher_evidence;
CREATE POLICY watcher_evidence_rls_insert ON watcher_evidence FOR INSERT
  WITH CHECK (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_evidence_rls_update ON watcher_evidence;
CREATE POLICY watcher_evidence_rls_update ON watcher_evidence FOR UPDATE
  USING (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_evidence_rls_delete ON watcher_evidence;
CREATE POLICY watcher_evidence_rls_delete ON watcher_evidence FOR DELETE
  USING (user_id = (SELECT current_setting('app.current_user_id')));

-- NIST CSF self-assessment scores (historical, one row per assessment)
CREATE TABLE IF NOT EXISTS watcher_nist_scores (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id TEXT NOT NULL,
  identify_score INTEGER CHECK (identify_score BETWEEN 1 AND 5),
  protect_score INTEGER CHECK (protect_score BETWEEN 1 AND 5),
  detect_score INTEGER CHECK (detect_score BETWEEN 1 AND 5),
  respond_score INTEGER CHECK (respond_score BETWEEN 1 AND 5),
  recover_score INTEGER CHECK (recover_score BETWEEN 1 AND 5),
  notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_watcher_nist_scores_user_created ON watcher_nist_scores(user_id, created_at DESC);

ALTER TABLE watcher_nist_scores ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS watcher_nist_scores_rls_select ON watcher_nist_scores;
CREATE POLICY watcher_nist_scores_rls_select ON watcher_nist_scores FOR SELECT
  USING (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_nist_scores_rls_insert ON watcher_nist_scores;
CREATE POLICY watcher_nist_scores_rls_insert ON watcher_nist_scores FOR INSERT
  WITH CHECK (user_id = (SELECT current_setting('app.current_user_id')));

DROP POLICY IF EXISTS watcher_nist_scores_rls_delete ON watcher_nist_scores;
CREATE POLICY watcher_nist_scores_rls_delete ON watcher_nist_scores FOR DELETE
  USING (user_id = (SELECT current_setting('app.current_user_id')));
