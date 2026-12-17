-- ==============================================================================
-- AI Guardian - Security State Database Roles & Least-Privilege Grants
-- Database: ai_guardian_security
-- NOTE: Executed via Python init runner which substitutes password placeholders
--       from environment variables. Never store real passwords in this file.
-- ==============================================================================

-- 1. Create dedicated database users
CREATE USER IF NOT EXISTS '${TIDB_GUARDIAN_APP_USER}'@'%' IDENTIFIED BY '${TIDB_GUARDIAN_APP_PASSWORD}';
ALTER USER '${TIDB_GUARDIAN_APP_USER}'@'%' IDENTIFIED BY '${TIDB_GUARDIAN_APP_PASSWORD}';
CREATE USER IF NOT EXISTS '${TIDB_GUARDIAN_READONLY_USER}'@'%' IDENTIFIED BY '${TIDB_GUARDIAN_READONLY_PASSWORD}';
ALTER USER '${TIDB_GUARDIAN_READONLY_USER}'@'%' IDENTIFIED BY '${TIDB_GUARDIAN_READONLY_PASSWORD}';

-- 2. guardian_app: operational read/write on state tables.
--    No DDL, DROP, TRUNCATE, GRANT or DELETE on any table.
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.users TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.refresh_tokens TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.agents TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.missions TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.requests TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.pipeline_stages TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.decisions TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.ai_advisories TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.approvals TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.tickets TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.alerts TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.behavior_baselines TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT, UPDATE ON ai_guardian_security.audit_chain_head TO '${TIDB_GUARDIAN_APP_USER}'@'%';

-- 3. Guardrail configuration is READ-ONLY for the runtime app. It is changed only
--    through the owner account (migrations), so the app cannot rewrite its own rules.
GRANT SELECT ON ai_guardian_security.role_ceilings TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT ON ai_guardian_security.query_templates TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT ON ai_guardian_security.column_catalog TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT ON ai_guardian_security.policies TO '${TIDB_GUARDIAN_APP_USER}'@'%';

-- 4. Append-only tables: INSERT + SELECT only (no UPDATE, no DELETE).
GRANT SELECT, INSERT ON ai_guardian_security.audit_log TO '${TIDB_GUARDIAN_APP_USER}'@'%';
GRANT SELECT, INSERT ON ai_guardian_security.executions TO '${TIDB_GUARDIAN_APP_USER}'@'%';

-- 5. guardian_readonly: reporting / audit read-only access.
GRANT SELECT ON ai_guardian_security.* TO '${TIDB_GUARDIAN_READONLY_USER}'@'%';
