-- Analytical & Governance Audit Queries (prompt-guard-lite)
SELECT decision, COUNT(*) AS event_count, ROUND(AVG(risk_score), 2) AS avg_risk_score
FROM prompt_guard_audits
GROUP BY decision
ORDER BY event_count DESC;

SELECT threat_category, COUNT(*) AS violations, MAX(risk_score) AS peak_risk
FROM prompt_guard_audits
WHERE decision IN ('FLAG', 'BLOCK')
GROUP BY threat_category
ORDER BY peak_risk DESC;

SELECT ROUND(SUM(spend_usd), 2) AS total_spend_usd,
       SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) AS blocked_events
FROM prompt_guard_audits;
