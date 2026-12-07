CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_type VARCHAR(10) NOT NULL CHECK (scan_type IN ('url', 'message')),
    content TEXT NOT NULL,
    risk_score SMALLINT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_level VARCHAR(10) NOT NULL CHECK (risk_level IN ('low', 'medium', 'high')),
    findings JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    engine VARCHAR(100) NOT NULL DEFAULT 'JavaScript fallback detection engine',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_type_created_at ON scans (scan_type, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_risk_level ON scans (risk_level);
CREATE INDEX IF NOT EXISTS idx_scans_findings ON scans USING GIN (findings);

-- Quick check after running this file:
-- SELECT id, scan_type, risk_score, risk_level, created_at FROM scans ORDER BY created_at DESC;
