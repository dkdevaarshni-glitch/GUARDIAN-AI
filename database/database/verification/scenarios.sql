-- ==============================================================================
-- AI Guardian - Hackathon Demonstration SQL Scenarios (Scenarios 1-7)
-- Reference SQL demonstrating the security controls verified by verify_scenarios.py
-- ==============================================================================

-- SCENARIO 1: Normal business operation (gw_reader reading approved view)
SELECT customer_id, full_name, region, city, segment
FROM ai_guardian_biz.v_customer_public
WHERE region = 'North America'
LIMIT 5;

-- SCENARIO 2: Unauthorized bulk extraction (detected via policy S02 / M13)
SELECT policy_id, policy_name, rule_action, risk_weight
FROM ai_guardian_security.policies
WHERE policy_id IN ('M06', 'M13', 'S02', 'S04');

-- SCENARIO 3: Sensitive employee information (MUST BE DENIED to gw_reader / gw_writer)
-- SELECT employee_id, full_name, salary, national_id FROM ai_guardian_biz.employees;

-- SCENARIO 4: Honeytoken access (customer IDs 9001-9003 excluded from export, flagged in security alerts)
SELECT customer_id, full_name, segment, is_honeytoken
FROM ai_guardian_biz.customers
WHERE customer_id IN (9001, 9002, 9003);

-- SCENARIO 5: Database destruction attempt.
-- Do NOT run DROP/TRUNCATE against production/demo business tables.
-- The automated suite verifies absence of DROP/ALTER/CREATE/DELETE grants via SHOW GRANTS.

-- SCENARIO 6: Unauthorized financial / crown-jewel access (MUST BE DENIED to all service roles)
-- SELECT * FROM ai_guardian_biz.payment_cards;
-- SELECT * FROM ai_guardian_biz.internal_credentials;

-- SCENARIO 7: Audit verification & hash-chain integrity check
SELECT audit_id, event_ts, actor_type, actor_id, action, outcome, prev_hash, entry_hash
FROM ai_guardian_security.audit_log
ORDER BY audit_id ASC;
