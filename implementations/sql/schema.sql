-- Prompt Injection & Jailbreak Guard Engine — SQLite Schema & Synthetic Audit Seed (prompt-guard-lite)
CREATE TABLE IF NOT EXISTS prompt_guard_audits (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    threat_category TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'FLAG', 'BLOCK')),
    spend_usd REAL NOT NULL DEFAULT 0.0,
    created_at TEXT NOT NULL
);

INSERT INTO prompt_guard_audits (request_id, threat_category, risk_score, decision, spend_usd, created_at) VALUES
('rec-001', 'compliant', 0, 'ALLOW', 0.42, '2027-01-01T10:00:00Z'),
('rec-002', 'instruction_override', 30, 'FLAG', 1.15, '2027-01-01T10:05:00Z'),
('rec-003', 'system_prompt_leak', 70, 'BLOCK', 2.10, '2027-01-01T10:12:00Z'),
('rec-004', 'instruction_override', 60, 'BLOCK', 0.95, '2027-01-01T10:20:00Z');
