-- ==============================================================================
-- AI Guardian - Security State Database Schema (TiDB Cloud / MySQL-compatible)
-- Database: ai_guardian_security
-- All timestamps are stored in UTC (DATETIME(6)).
-- UUIDs are stored as CHAR(36). Structured lists/objects use native JSON.
-- ==============================================================================

CREATE DATABASE IF NOT EXISTS ai_guardian_security
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE ai_guardian_security;

-- ------------------------------------------------------------------------------
-- 0. Migration tracking
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migrations (
    migration_id VARCHAR(64) NOT NULL,
    description VARCHAR(255) NOT NULL,
    checksum_sha256 CHAR(64) NOT NULL,
    applied_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (migration_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 1. users (human operators: ADMIN, MANAGER, APPROVER, AUDITOR)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id CHAR(36) NOT NULL,
    username VARCHAR(64) NOT NULL,
    email VARCHAR(255) NOT NULL,
    full_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role ENUM('ADMIN', 'MANAGER', 'APPROVER', 'AUDITOR') NOT NULL DEFAULT 'MANAGER',
    status ENUM('ACTIVE', 'INACTIVE', 'LOCKED') NOT NULL DEFAULT 'ACTIVE',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    failed_login_count INT NOT NULL DEFAULT 0,
    locked_until DATETIME(6) NULL,
    password_changed_at DATETIME(6) NULL,
    last_login_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    KEY idx_users_role_status (role, status),
    KEY idx_users_active (is_active),
    CONSTRAINT chk_users_failed_login CHECK (failed_login_count >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 2. refresh_tokens (hashed refresh tokens only; raw tokens never stored)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_id CHAR(36) NOT NULL,
    user_id CHAR(36) NOT NULL,
    token_hash CHAR(64) NOT NULL,
    family_id CHAR(36) NOT NULL,
    issued_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    expires_at DATETIME(6) NOT NULL,
    revoked_at DATETIME(6) NULL,
    replaced_by_token_id CHAR(36) NULL,
    ip_address VARCHAR(45) NULL,
    user_agent VARCHAR(500) NULL,
    PRIMARY KEY (token_id),
    UNIQUE KEY uq_refresh_tokens_hash (token_hash),
    KEY idx_refresh_tokens_user_active (user_id, revoked_at, expires_at),
    KEY idx_refresh_tokens_family (family_id),
    KEY idx_refresh_tokens_expires (expires_at),
    CONSTRAINT fk_refresh_tokens_user
        FOREIGN KEY (user_id) REFERENCES users (user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 3. agents (registered AI agents with Argon2id/keyed API key hashes)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agents (
    agent_id CHAR(36) NOT NULL,
    agent_name VARCHAR(80) NOT NULL,
    description VARCHAR(500) NOT NULL,
    owner_user_id CHAR(36) NOT NULL,
    key_prefix VARCHAR(32) NOT NULL,
    api_key_hash VARCHAR(255) NOT NULL,
    status ENUM('ACTIVE', 'IDLE', 'SUSPENDED', 'QUARANTINED', 'REVOKED') NOT NULL DEFAULT 'ACTIVE',
    risk_tier ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL DEFAULT 'LOW',
    max_requests_per_min INT NOT NULL DEFAULT 60,
    quarantined_at DATETIME(6) NULL,
    quarantine_reason VARCHAR(500) NULL,
    last_seen_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (agent_id),
    UNIQUE KEY uq_agents_name (agent_name),
    UNIQUE KEY uq_agents_key_prefix (key_prefix),
    KEY idx_agents_owner (owner_user_id),
    KEY idx_agents_status (status),
    CONSTRAINT fk_agents_owner
        FOREIGN KEY (owner_user_id) REFERENCES users (user_id),
    CONSTRAINT chk_agents_rate_limit CHECK (max_requests_per_min > 0 AND max_requests_per_min <= 10000)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 4. role_ceilings (hard guardrails per role/agent tier)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS role_ceilings (
    ceiling_id CHAR(36) NOT NULL,
    role_name VARCHAR(64) NOT NULL,
    max_rows_per_query INT NOT NULL,
    max_ops_per_mission INT NOT NULL,
    allowed_operations JSON NOT NULL,
    max_sensitivity ENUM('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED') NOT NULL DEFAULT 'CONFIDENTIAL',
    allow_write BOOLEAN NOT NULL DEFAULT FALSE,
    allow_delete BOOLEAN NOT NULL DEFAULT FALSE,
    require_approval_above_rows INT NOT NULL DEFAULT 100,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (ceiling_id),
    UNIQUE KEY uq_role_ceilings_name (role_name),
    CONSTRAINT chk_role_ceilings_rows CHECK (max_rows_per_query > 0 AND max_rows_per_query <= 10000),
    CONSTRAINT chk_role_ceilings_ops CHECK (max_ops_per_mission > 0),
    CONSTRAINT chk_role_ceilings_approval_rows CHECK (require_approval_above_rows >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 5. query_templates (pre-approved structured operation templates T01-T10)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS query_templates (
    template_id VARCHAR(16) NOT NULL,
    template_name VARCHAR(120) NOT NULL,
    description VARCHAR(500) NOT NULL,
    operation_type ENUM('SELECT', 'INSERT', 'UPDATE', 'DELETE') NOT NULL,
    target_object VARCHAR(128) NOT NULL,
    allowed_columns JSON NOT NULL,
    required_filters JSON NOT NULL,
    max_rows INT NOT NULL DEFAULT 100,
    sensitivity_level ENUM('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED') NOT NULL DEFAULT 'PUBLIC',
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_by CHAR(36) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (template_id),
    UNIQUE KEY uq_query_templates_name (template_name),
    KEY idx_query_templates_target (target_object, operation_type),
    CONSTRAINT fk_query_templates_creator
        FOREIGN KEY (created_by) REFERENCES users (user_id) ON DELETE SET NULL,
    CONSTRAINT chk_query_templates_max_rows CHECK (max_rows > 0 AND max_rows <= 1000)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 6. column_catalog (sensitivity, PII, masking, allowlist metadata)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS column_catalog (
    catalog_id BIGINT NOT NULL AUTO_INCREMENT,
    database_name VARCHAR(64) NOT NULL,
    table_name VARCHAR(64) NOT NULL,
    column_name VARCHAR(64) NOT NULL,
    data_type VARCHAR(64) NOT NULL,
    sensitivity_level ENUM('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'CROWN_JEWEL') NOT NULL,
    pii_category VARCHAR(64) NULL,
    masking_rule ENUM('NONE', 'PARTIAL_EMAIL', 'PARTIAL_PHONE', 'LAST4', 'REDACT', 'HASH') NOT NULL DEFAULT 'NONE',
    is_selectable BOOLEAN NOT NULL DEFAULT FALSE,
    is_writable BOOLEAN NOT NULL DEFAULT FALSE,
    is_filterable BOOLEAN NOT NULL DEFAULT FALSE,
    notes VARCHAR(500) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (catalog_id),
    UNIQUE KEY uq_column_catalog_target (database_name, table_name, column_name),
    KEY idx_column_catalog_sensitivity (sensitivity_level),
    KEY idx_column_catalog_table (table_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 7. policies (deterministic security & mandatory rules M01-M13, S01-S08)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS policies (
    policy_id VARCHAR(16) NOT NULL,
    policy_name VARCHAR(120) NOT NULL,
    category ENUM('MANDATORY', 'SECURITY', 'ANOMALY', 'RATE_LIMIT') NOT NULL,
    rule_action ENUM('ALLOW', 'REQUIRE_APPROVAL', 'BLOCK') NOT NULL,
    is_mandatory BOOLEAN NOT NULL DEFAULT FALSE,
    priority INT NOT NULL DEFAULT 100,
    condition_json JSON NOT NULL,
    risk_weight INT NOT NULL DEFAULT 0,
    description VARCHAR(500) NOT NULL,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by CHAR(36) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (policy_id),
    UNIQUE KEY uq_policies_name (policy_name),
    KEY idx_policies_enabled_priority (is_enabled, category, priority),
    CONSTRAINT fk_policies_updated_by
        FOREIGN KEY (updated_by) REFERENCES users (user_id) ON DELETE SET NULL,
    CONSTRAINT chk_policies_risk_weight CHECK (risk_weight >= 0 AND risk_weight <= 100)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 8. missions (manager-authorized scopes assigned to an AI agent)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS missions (
    mission_id CHAR(36) NOT NULL,
    manager_id CHAR(36) NOT NULL,
    agent_id CHAR(36) NOT NULL,
    title VARCHAR(120) NOT NULL,
    instruction_text TEXT NOT NULL,
    allowed_operations JSON NOT NULL,
    allowed_tables JSON NOT NULL,
    allowed_columns JSON NOT NULL,
    allowed_templates JSON NOT NULL,
    max_rows INT NOT NULL DEFAULT 100,
    max_operations INT NOT NULL DEFAULT 50,
    operations_used INT NOT NULL DEFAULT 0,
    status ENUM('ACTIVE', 'EXPIRED', 'REVOKED', 'COMPLETED') NOT NULL DEFAULT 'ACTIVE',
    starts_at DATETIME(6) NOT NULL,
    expires_at DATETIME(6) NOT NULL,
    revoked_by CHAR(36) NULL,
    revoked_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (mission_id),
    KEY idx_missions_agent_status (agent_id, status, expires_at),
    KEY idx_missions_manager (manager_id, created_at),
    CONSTRAINT fk_missions_manager
        FOREIGN KEY (manager_id) REFERENCES users (user_id),
    CONSTRAINT fk_missions_agent
        FOREIGN KEY (agent_id) REFERENCES agents (agent_id),
    CONSTRAINT fk_missions_revoked_by
        FOREIGN KEY (revoked_by) REFERENCES users (user_id) ON DELETE SET NULL,
    CONSTRAINT chk_missions_limits CHECK (max_rows > 0 AND max_rows <= 1000 AND max_operations > 0 AND operations_used >= 0),
    CONSTRAINT chk_missions_window CHECK (expires_at > starts_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 9. requests (structured operation requests submitted by AI agents)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS requests (
    request_id CHAR(36) NOT NULL,
    agent_id CHAR(36) NOT NULL,
    mission_id CHAR(36) NULL,
    template_id VARCHAR(16) NULL,
    idempotency_key VARCHAR(128) NOT NULL,
    operation_type ENUM('SELECT', 'INSERT', 'UPDATE', 'DELETE') NOT NULL,
    target_object VARCHAR(128) NOT NULL,
    columns_json JSON NOT NULL,
    filters_json JSON NOT NULL,
    payload_json JSON NOT NULL,
    operation_hash CHAR(64) NOT NULL,
    justification TEXT NULL,
    estimated_rows INT NULL,
    status ENUM(
        'RECEIVED',
        'VALIDATED',
        'PENDING_APPROVAL',
        'APPROVED',
        'REJECTED',
        'BLOCKED',
        'EXECUTING',
        'EXECUTED',
        'EXECUTION_FAILED',
        'EXPIRED'
    ) NOT NULL DEFAULT 'RECEIVED',
    client_ip VARCHAR(45) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    decided_at DATETIME(6) NULL,
    completed_at DATETIME(6) NULL,
    PRIMARY KEY (request_id),
    UNIQUE KEY uq_requests_agent_idempotency (agent_id, idempotency_key),
    KEY idx_requests_agent_created (agent_id, created_at),
    KEY idx_requests_mission (mission_id, created_at),
    KEY idx_requests_status_created (status, created_at),
    KEY idx_requests_target (target_object),
    CONSTRAINT fk_requests_agent
        FOREIGN KEY (agent_id) REFERENCES agents (agent_id),
    CONSTRAINT fk_requests_mission
        FOREIGN KEY (mission_id) REFERENCES missions (mission_id) ON DELETE SET NULL,
    CONSTRAINT fk_requests_template
        FOREIGN KEY (template_id) REFERENCES query_templates (template_id) ON DELETE SET NULL,
    CONSTRAINT chk_requests_est_rows CHECK (estimated_rows IS NULL OR estimated_rows >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 10. pipeline_stages (ordered evaluation stages per request)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pipeline_stages (
    stage_id BIGINT NOT NULL AUTO_INCREMENT,
    request_id CHAR(36) NOT NULL,
    stage_order INT NOT NULL,
    stage_name VARCHAR(64) NOT NULL,
    stage_status ENUM('PASS', 'WARN', 'FAIL', 'SKIP') NOT NULL,
    outcome_code VARCHAR(64) NULL,
    details_json JSON NOT NULL,
    duration_ms INT NOT NULL DEFAULT 0,
    executed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (stage_id),
    UNIQUE KEY uq_pipeline_stages_req_order (request_id, stage_order),
    KEY idx_pipeline_stages_req (request_id),
    CONSTRAINT fk_pipeline_stages_request
        FOREIGN KEY (request_id) REFERENCES requests (request_id) ON DELETE CASCADE,
    CONSTRAINT chk_pipeline_stages_order CHECK (stage_order > 0),
    CONSTRAINT chk_pipeline_stages_duration CHECK (duration_ms >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 11. decisions (final deterministic + risk decision for each request)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS decisions (
    decision_id CHAR(36) NOT NULL,
    request_id CHAR(36) NOT NULL,
    decision ENUM('ALLOW', 'PENDING', 'BLOCK') NOT NULL,
    risk_score INT NOT NULL,
    risk_level ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
    policy_hits_json JSON NOT NULL,
    anomaly_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    ai_risk_hint INT NULL,
    reason_codes_json JSON NOT NULL,
    reason_summary VARCHAR(500) NOT NULL,
    decided_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (decision_id),
    UNIQUE KEY uq_decisions_request (request_id),
    KEY idx_decisions_outcome_time (decision, risk_level, decided_at),
    CONSTRAINT fk_decisions_request
        FOREIGN KEY (request_id) REFERENCES requests (request_id) ON DELETE CASCADE,
    CONSTRAINT chk_decisions_risk_score CHECK (risk_score >= 0 AND risk_score <= 100),
    CONSTRAINT chk_decisions_anomaly CHECK (anomaly_score >= 0.00 AND anomaly_score <= 100.00),
    CONSTRAINT chk_decisions_ai_hint CHECK (ai_risk_hint IS NULL OR (ai_risk_hint >= 0 AND ai_risk_hint <= 20))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 12. ai_advisories (advisory-only AI evaluation; cannot lower severity)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ai_advisories (
    advisory_id CHAR(36) NOT NULL,
    request_id CHAR(36) NOT NULL,
    model_name VARCHAR(80) NOT NULL,
    advisory_status ENUM('COMPLETED', 'UNAVAILABLE', 'TIMEOUT', 'INVALID_OUTPUT', 'SKIPPED') NOT NULL,
    risk_hint INT NULL,
    recommendation ENUM('NONE', 'REVIEW') NOT NULL DEFAULT 'NONE',
    concerns_json JSON NOT NULL,
    raw_summary TEXT NULL,
    latency_ms INT NOT NULL DEFAULT 0,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (advisory_id),
    KEY idx_ai_advisories_request (request_id),
    CONSTRAINT fk_ai_advisories_request
        FOREIGN KEY (request_id) REFERENCES requests (request_id) ON DELETE CASCADE,
    CONSTRAINT chk_ai_advisories_hint CHECK (risk_hint IS NULL OR (risk_hint >= 0 AND risk_hint <= 20)),
    CONSTRAINT chk_ai_advisories_latency CHECK (latency_ms >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 13. approvals (human-in-the-loop single-use approval records)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS approvals (
    approval_id CHAR(36) NOT NULL,
    request_id CHAR(36) NOT NULL,
    operation_hash CHAR(64) NOT NULL,
    required_role ENUM('APPROVER', 'ADMIN') NOT NULL DEFAULT 'ADMIN',
    status ENUM('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'INVALIDATED') NOT NULL DEFAULT 'PENDING',
    decided_by CHAR(36) NULL,
    decision_reason_code VARCHAR(64) NULL,
    decision_note VARCHAR(500) NULL,
    expires_at DATETIME(6) NOT NULL,
    decided_at DATETIME(6) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (approval_id),
    UNIQUE KEY uq_approvals_request (request_id),
    KEY idx_approvals_status_expires (status, expires_at),
    KEY idx_approvals_decider (decided_by),
    CONSTRAINT fk_approvals_request
        FOREIGN KEY (request_id) REFERENCES requests (request_id) ON DELETE CASCADE,
    CONSTRAINT fk_approvals_decided_by
        FOREIGN KEY (decided_by) REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 14. tickets (single-use short-lived execution tickets for the gateway)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tickets (
    ticket_id CHAR(36) NOT NULL,
    request_id CHAR(36) NOT NULL,
    approval_id CHAR(36) NULL,
    operation_hash CHAR(64) NOT NULL,
    ticket_hash CHAR(64) NOT NULL,
    status ENUM('ISSUED', 'CONSUMED', 'EXPIRED', 'REVOKED') NOT NULL DEFAULT 'ISSUED',
    issued_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    expires_at DATETIME(6) NOT NULL,
    consumed_at DATETIME(6) NULL,
    PRIMARY KEY (ticket_id),
    UNIQUE KEY uq_tickets_hash (ticket_hash),
    KEY idx_tickets_request (request_id),
    KEY idx_tickets_status_expires (status, expires_at),
    CONSTRAINT fk_tickets_request
        FOREIGN KEY (request_id) REFERENCES requests (request_id) ON DELETE CASCADE,
    CONSTRAINT fk_tickets_approval
        FOREIGN KEY (approval_id) REFERENCES approvals (approval_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 15. executions (append-only gateway execution records; INSERT + SELECT only for app)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS executions (
    execution_id CHAR(36) NOT NULL,
    request_id CHAR(36) NOT NULL,
    ticket_id CHAR(36) NULL,
    attempt_no INT NOT NULL DEFAULT 1,
    gateway_nonce VARCHAR(64) NOT NULL,
    target_object VARCHAR(128) NOT NULL,
    operation_type ENUM('SELECT', 'INSERT', 'UPDATE', 'DELETE') NOT NULL,
    execution_status ENUM('EXECUTED', 'FAILED', 'UNKNOWN', 'DENIED') NOT NULL,
    row_count INT NULL,
    affected_rows INT NULL,
    honeytoken_triggered BOOLEAN NOT NULL DEFAULT FALSE,
    latency_ms INT NOT NULL DEFAULT 0,
    error_code VARCHAR(64) NULL,
    error_message VARCHAR(500) NULL,
    executed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (execution_id),
    UNIQUE KEY uq_executions_nonce (gateway_nonce),
    KEY idx_executions_request (request_id, attempt_no),
    KEY idx_executions_honeytoken (honeytoken_triggered, executed_at),
    CONSTRAINT fk_executions_request
        FOREIGN KEY (request_id) REFERENCES requests (request_id),
    CONSTRAINT fk_executions_ticket
        FOREIGN KEY (ticket_id) REFERENCES tickets (ticket_id) ON DELETE SET NULL,
    CONSTRAINT chk_executions_attempt CHECK (attempt_no >= 1),
    CONSTRAINT chk_executions_latency CHECK (latency_ms >= 0)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 16. alerts (security alerts for policy violations, anomalies, honeytokens)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    alert_id CHAR(36) NOT NULL,
    severity ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL') NOT NULL,
    alert_type VARCHAR(64) NOT NULL,
    title VARCHAR(200) NOT NULL,
    summary VARCHAR(1000) NOT NULL,
    status ENUM('OPEN', 'INVESTIGATING', 'RESOLVED', 'DISMISSED') NOT NULL DEFAULT 'OPEN',
    agent_id CHAR(36) NULL,
    request_id CHAR(36) NULL,
    execution_id CHAR(36) NULL,
    evidence_json JSON NOT NULL,
    assigned_to CHAR(36) NULL,
    resolved_by CHAR(36) NULL,
    resolution_note VARCHAR(500) NULL,
    created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    resolved_at DATETIME(6) NULL,
    PRIMARY KEY (alert_id),
    KEY idx_alerts_status_severity (status, severity, created_at),
    KEY idx_alerts_agent (agent_id, created_at),
    KEY idx_alerts_request (request_id),
    CONSTRAINT fk_alerts_agent
        FOREIGN KEY (agent_id) REFERENCES agents (agent_id) ON DELETE SET NULL,
    CONSTRAINT fk_alerts_request
        FOREIGN KEY (request_id) REFERENCES requests (request_id) ON DELETE SET NULL,
    CONSTRAINT fk_alerts_execution
        FOREIGN KEY (execution_id) REFERENCES executions (execution_id) ON DELETE SET NULL,
    CONSTRAINT fk_alerts_assigned_to
        FOREIGN KEY (assigned_to) REFERENCES users (user_id) ON DELETE SET NULL,
    CONSTRAINT fk_alerts_resolved_by
        FOREIGN KEY (resolved_by) REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 17. behavior_baselines (rolling statistical baselines per agent)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS behavior_baselines (
    baseline_id CHAR(36) NOT NULL,
    agent_id CHAR(36) NOT NULL,
    avg_requests_per_hour DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    stddev_requests_per_hour DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    avg_rows_per_query DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    stddev_rows_per_query DECIMAL(10,2) NOT NULL DEFAULT 0.00,
    known_tables_json JSON NOT NULL,
    typical_hours_json JSON NOT NULL,
    sample_count BIGINT NOT NULL DEFAULT 0,
    last_block_count_24h INT NOT NULL DEFAULT 0,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (baseline_id),
    UNIQUE KEY uq_behavior_baselines_agent (agent_id),
    CONSTRAINT fk_behavior_baselines_agent
        FOREIGN KEY (agent_id) REFERENCES agents (agent_id) ON DELETE CASCADE,
    CONSTRAINT chk_baselines_nonneg CHECK (
        avg_requests_per_hour >= 0 AND avg_rows_per_query >= 0 AND sample_count >= 0 AND last_block_count_24h >= 0
    )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ------------------------------------------------------------------------------
-- 18. audit_log + audit_chain_head (append-only tamper-evident SHA-256 chain)
-- guardian_app receives INSERT and SELECT ONLY on audit_log (no UPDATE/DELETE).
-- Concurrent writers serialize on audit_chain_head via SELECT ... FOR UPDATE.
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    audit_id BIGINT NOT NULL AUTO_INCREMENT,
    event_uuid CHAR(36) NOT NULL,
    event_ts DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    actor_type ENUM('USER', 'AGENT', 'SYSTEM', 'GATEWAY') NOT NULL,
    actor_id VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    target_type VARCHAR(64) NOT NULL,
    target_id VARCHAR(64) NULL,
    request_id CHAR(36) NULL,
    outcome VARCHAR(32) NOT NULL,
    ip_address VARCHAR(45) NULL,
    details_json JSON NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    PRIMARY KEY (audit_id),
    UNIQUE KEY uq_audit_log_uuid (event_uuid),
    UNIQUE KEY uq_audit_log_entry_hash (entry_hash),
    KEY idx_audit_log_ts (event_ts),
    KEY idx_audit_log_actor (actor_type, actor_id, event_ts),
    KEY idx_audit_log_action (action, event_ts),
    KEY idx_audit_log_request (request_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_chain_head (
    head_id TINYINT NOT NULL,
    last_audit_id BIGINT NOT NULL DEFAULT 0,
    last_entry_hash CHAR(64) NOT NULL,
    updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    PRIMARY KEY (head_id),
    CONSTRAINT chk_audit_chain_head_singleton CHECK (head_id = 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
