# AI Guardian Database Integration Contract

This contract defines how the **Guardian Backend**, **Risk & Policy Engine**, and **Secure Gateway** integrate with the two TiDB Cloud databases (`ai_guardian_security` and `ai_guardian_biz`).

> **Zero-Bypass Invariant**: AI agents and the React frontend **NEVER** receive database credentials or connect directly to either database. Only the Guardian Backend accesses `ai_guardian_security`, and only the Secure Gateway accesses `ai_guardian_biz`.

---

## 1. Service-to-Database Access Matrix

| Service | Database | Role Used | Connection Rules |
|---------|----------|-----------|------------------|
| Guardian Backend | `ai_guardian_security` | `guardian_app` | TLS mandatory, `time_zone='+00:00'`, pessimistic txn mode |
| Analytics / Audit Reader | `ai_guardian_security` | `guardian_readonly` | Read-only queries (`SELECT` only) |
| Secure Gateway (Reads) | `ai_guardian_biz` | `gw_reader` | `SELECT` ONLY on the 7 `v_*` views |
| Secure Gateway (Writes) | `ai_guardian_biz` | `gw_writer` | Table-level `SELECT` / `INSERT` / `UPDATE` on four operational tables; Secure Gateway must enforce approved-column allowlists because TiDB table grants do not enforce column restrictions |
| Setup / Migrations | Both | `owner` | Offline/CLI setup only (`database/config/cli.py`); never in app `.env` |

---

## 2. Transaction Behavior & Error Handling

- **Audit Log Appends**: Always call `append_audit_event(...)` inside the **same transaction** as the state change (`decisions`, `approvals`, `missions`, `alerts`). `audit_chain_head` is locked via `SELECT ... FOR UPDATE` to serialize the SHA-256 chain safely under concurrency in TiDB.
- **Single-Use Approval Claim**:
  ```sql
  UPDATE approvals
  SET status = 'APPROVED', decided_by = %s, decided_at = UTC_TIMESTAMP(6), decision_note = %s
  WHERE approval_id = %s AND status = 'PENDING' AND operation_hash = %s AND expires_at > UTC_TIMESTAMP(6);
  ```
  Verify `cursor.rowcount == 1`; if `0`, return HTTP `409 ALREADY_DECIDED` / `EXPIRED` / `HASH_MISMATCH`.
- **Single-Use Ticket Consumption**:
  ```sql
  UPDATE tickets
  SET status = 'CONSUMED', consumed_at = UTC_TIMESTAMP(6)
  WHERE ticket_id = %s AND status = 'ISSUED' AND operation_hash = %s AND expires_at > UTC_TIMESTAMP(6);
  ```
- **Idempotency Claim**:
  `requests` enforces `UNIQUE KEY uq_requests_agent_idempotency (agent_id, idempotency_key)`. Insert with `INSERT IGNORE` or handle MySQL error `1062` (`ER_DUP_ENTRY`) to return the stored decision/result without re-evaluating or re-executing.

---

## 3. Backend Lifecycle Flows (SQL Patterns)

### A. Agent Registration
1. Generate key via `generate_agent_api_key(pepper)` -> `(raw_key, key_prefix, api_key_hash)`.
2. `INSERT INTO agents (agent_id, agent_name, description, owner_user_id, key_prefix, api_key_hash, status) VALUES (...)`.
3. Return `raw_key` **once** to admin; never log or re-read plaintext key.

### B. Manager Mission Creation
1. Validate requested `allowed_operations`, `allowed_tables`, and `max_rows` against `role_ceilings`.
2. `INSERT INTO missions (...)` with `status='ACTIVE'`, `starts_at`, `expires_at`, `operations_used=0`.

### C. Request Intake, Pipeline Stages & Decision
1. `INSERT INTO requests (...)` with `status='RECEIVED'` and canonical `operation_hash = SHA256(canonical_json(op))`.
2. Record each evaluation step in `pipeline_stages (request_id, stage_order, stage_name, stage_status, outcome_code, details_json, duration_ms)`.
3. Optionally store Guardian AI advisory in `ai_advisories` (`advisory_status='UNAVAILABLE'` if unreachable; never lowers severity).
4. In one transaction:
   - `INSERT INTO decisions (...)`
   - `UPDATE requests SET status = ..., decided_at = UTC_TIMESTAMP(6)`
   - If `PENDING`: `INSERT INTO approvals (...)`
   - If `ALLOW`: `INSERT INTO tickets (...)`
   - If `BLOCK` or anomaly: `INSERT INTO alerts (...)`
   - `append_audit_event(...)` into `audit_log`

### D. Gateway Execution & Honeytoken Check
1. Gateway verifies HMAC signature, timestamp (`<= 60s`), nonce uniqueness, and consumes single-use `tickets` row (via backend) or validates allowlisted view/table + `column_catalog`.
2. Reads execute via `gw_reader` against `v_*` views ONLY (e.g., `SELECT ... FROM v_customer_contact WHERE customer_id = %s LIMIT 10`).
3. Writes execute via `gw_writer` with parameterized SQL (`UPDATE orders SET status = %s WHERE order_id = %s`). The gateway must reject every field that is not present in `column_catalog` or whose `is_selectable` / `is_writable` / `is_filterable` flag is `FALSE` (deny-by-default; every business column is catalogued, see the generated data dictionary). TiDB table-level grants currently do not enforce column restrictions on the four granted tables, so no other component may hold these credentials and no agent may connect directly.
4. Gateway applies masking rules from `column_catalog` (`PARTIAL_EMAIL`, `PARTIAL_PHONE`).
5. If any accessed/filtered `customer_id` is in `(9001, 9002, 9003)`, Gateway/Backend records `executions.honeytoken_triggered = TRUE`, inserts a `CRITICAL` `HONEYTOKEN_ACCESS` alert, sets `agents.status = 'QUARANTINED'`, and blocks row delivery.
