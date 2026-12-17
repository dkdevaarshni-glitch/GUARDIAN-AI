-- ==============================================================================
-- AI Guardian - Security State Seed Template (Users & Agents)
-- Database: ai_guardian_security
-- NOTE: Passwords and API keys are hashed at runtime with Argon2id by
--       database/config/generate_seeds.py (never store plaintext secrets here).
-- ==============================================================================

USE ai_guardian_security;

INSERT INTO users (user_id, username, email, full_name, password_hash, role, status, is_active)
VALUES
  ('20000000-0000-4000-8000-000000000001', 'admin', 'admin@aiguardian.local', 'Priya Nair (Admin)', '${ADMIN_PASSWORD_HASH}', 'ADMIN', 'ACTIVE', TRUE),
  ('20000000-0000-4000-8000-000000000002', 'mgr_sales', 'mgr.sales@aiguardian.local', 'Anita Rao (Sales Manager)', '${MANAGER_PASSWORD_HASH}', 'MANAGER', 'ACTIVE', TRUE),
  ('20000000-0000-4000-8000-000000000003', 'mgr_inventory', 'mgr.inventory@aiguardian.local', 'Rohan Mehta (Inventory Manager)', '${MANAGER_PASSWORD_HASH}', 'MANAGER', 'ACTIVE', TRUE),
  ('20000000-0000-4000-8000-000000000004', 'approver', 'approver@aiguardian.local', 'Maya Brooks (Security Approver)', '${APPROVER_PASSWORD_HASH}', 'APPROVER', 'ACTIVE', TRUE),
  ('20000000-0000-4000-8000-000000000005', 'auditor', 'auditor@aiguardian.local', 'Marcus Carter (Auditor)', '${AUDITOR_PASSWORD_HASH}', 'AUDITOR', 'ACTIVE', TRUE)
ON DUPLICATE KEY UPDATE
  full_name = VALUES(full_name),
  role = VALUES(role),
  status = VALUES(status),
  is_active = VALUES(is_active);
