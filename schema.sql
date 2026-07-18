-- ─────────────────────────────────────────────────────────────────
-- PassFort v2 — Supabase Schema
-- ─────────────────────────────────────────────────────────────────

-- Core table
CREATE TABLE IF NOT EXISTS password_logs (
  id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  score      SMALLINT NOT NULL CHECK (score >= 0 AND score <= 100),
  entropy    NUMERIC(7,2) NOT NULL CHECK (entropy >= 0),
  length     SMALLINT NOT NULL CHECK (length >= 1 AND length <= 512),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_logs_created_at
ON password_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_logs_score
ON password_logs (score);

-- Row Level Security
ALTER TABLE password_logs ENABLE ROW LEVEL SECURITY;

-- Remove old policies if they exist
DROP POLICY IF EXISTS "anon_insert" ON password_logs;
DROP POLICY IF EXISTS "anon_select" ON password_logs;

-- Create policies
CREATE POLICY "anon_insert"
ON password_logs
FOR INSERT
TO anon
WITH CHECK (true);

CREATE POLICY "anon_select"
ON password_logs
FOR SELECT
TO anon
USING (true);

-- Auto purge function
CREATE OR REPLACE FUNCTION purge_old_logs()
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    DELETE FROM password_logs
    WHERE created_at < NOW() - INTERVAL '90 days';
END;
$$;

-- Optional future columns
-- ALTER TABLE password_logs ADD COLUMN IF NOT EXISTS session_id TEXT;
-- CREATE INDEX IF NOT EXISTS idx_logs_session ON password_logs(session_id);