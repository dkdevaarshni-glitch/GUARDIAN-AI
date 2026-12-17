# AI Guardian Database Architecture

## 1. Overview

AI Guardian enforces an air-gapped trust boundary between untrusted AI agents and company operational data using two logically isolated databases hosted on **TiDB Cloud (MySQL 8.0-compatible)**:

1. **Security State Database (`ai_guardian_security`)**: Stores identity, RBAC, agent credentials, manager missions, structured operation requests, pipeline stage traces, risk decisions, AI advisories, human approvals, single-use execution tickets, execution logs, security alerts, behavioral baselines, policy rules, query templates, column sensitivity classifications, role ceilings, and a tamper-evident hash-chained audit log.
2. **Company Business Database (`ai_guardian_biz`)**: Stores realistic synthetic company operational data (`customers`, `employees`, `products`, `orders`, `order_items`) plus crown-jewel tables (`payment_cards`, `internal_credentials`) and 7 security-hardened views (`v_*`) that strip restricted columns and protect honeytoken export boundaries.

```text
[AI Agent] --(structured JSON only, no DB creds)--> [Guardian Backend] <--> (ai_guardian_security)
                                                            |
                                              (HMAC-signed ticketed request)
                                                            v
                                                    [Secure Gateway] <---> (ai_guardian_biz views & approved tables)
```

---

## 2. TiDB Cloud Compatibility & PostgreSQL 16 Adaptations

Because the conceptual specification targets PostgreSQL 16 while the runtime platform is **TiDB Cloud**, the following deterministic adaptations are applied without weakening any security invariant:

| PostgreSQL 16 Feature | TiDB Cloud Adaptation | Security Rationale |
|-----------------------|-----------------------|--------------------|
| Separate `schemas` inside one DB | Separate databases (`ai_guardian_security`, `ai_guardian_biz`) | Stronger privilege isolation via database-scoped `GRANT`s. |
| `UUID` type | `CHAR(36)` (`utf8mb4_unicode_ci`) | Exact 36-char UUIDv4 representation for joins and lookups. |
| `TIMESTAMPTZ` | `DATETIME(6)` always stored in UTC (`SET time_zone = '+00:00'`) | Microsecond precision; connection enforces UTC on every session. |
| `JSONB`, `TEXT[]`, `CIDR[]` | Native `JSON` | Structured JSON documents and arrays validated at application/DB layer. |
| `SERIAL` / `GENERATED ALWAYS AS IDENTITY` | `BIGINT NOT NULL AUTO_INCREMENT` | Standard monotonic PKs for high-volume logs and business rows. |
| `ON CONFLICT DO NOTHING / UPDATE` | `INSERT IGNORE` / `ON DUPLICATE KEY UPDATE` | Idempotent seed scripts and replay/duplicate detection via `affected_rows`. |
| Triggers for append-only `audit_log` | Database privileges (`INSERT, SELECT` only for `guardian_app`) + SHA-256 hash chain serialized via `audit_chain_head` locked with `SELECT ... FOR UPDATE` | TiDB does not support triggers; privilege separation prevents `UPDATE`/`DELETE` even if the app is compromised, and `FOR UPDATE` prevents concurrent hash-chain forks. |
| `pg_advisory_xact_lock` | Pessimistic transaction (`SELECT ... FOR UPDATE` on `audit_chain_head` / `tickets` / `approvals`) | TiDB supports pessimistic locking (`tidb_txn_mode = 'pessimistic'`). |
| Column-level `GRANT SELECT(col1, ...)` | `gw_reader` gets `SELECT` only on the seven safe views. `gw_writer` currently receives table-level DML on four operational tables. | View-only `gw_reader` cannot query base tables. **The `gw_writer` table-level grants do not hide restricted columns on those four tables; the trusted Secure Gateway must enforce `column_catalog` allowlists and exclusively hold the credentials.** |
| `CHECK` constraints | Explicit `CONSTRAINT chk_* CHECK (...)` + best-effort `SET SESSION tidb_enable_check_constraint = ON` | Enforcement is tier/version/configuration dependent. `verify_schema.py` attempts a rollback-safe invalid insert and reports whether the active session enforces the constraint; do not assume enforcement until that test passes. |

---

## 3. Documented Engineering Assumptions

Where exact field-by-field definitions from external documents were not present in this fresh workspace, the following sound engineering choices were made and documented for the backend and gateway teams:

1. **Primary Key Types**:
   - Entity records referenced across APIs (`users`, `refresh_tokens`, `agents`, `missions`, `requests`, `decisions`, `approvals`, `tickets`, `executions`, `alerts`, `behavior_baselines`, `ai_advisories`, `role_ceilings`) use `CHAR(36)` UUIDv4 primary keys.
   - Catalog/policy identifiers (`policies.policy_id`, `query_templates.template_id`) use short deterministic string IDs (`M01`–`M13`, `S01`–`S08`, `T01`–`T10`).
   - High-volume append-only logs and business rows (`audit_log`, `pipeline_stages`, `column_catalog`, business tables) use `BIGINT AUTO_INCREMENT`.
2. **Restricted Columns**:
   - `employees`: `salary`, `national_id`, `bank_account_no`.
   - `customers`: `tax_id`, `date_of_birth`, `credit_limit` (and `is_honeytoken` is hidden from all agent-facing views).
   - `products`: `cost_price`.
   - Crown-jewel tables (`payment_cards`, `internal_credentials`): completely inaccessible to `gw_reader` and `gw_writer`.
3. **Honeytokens**:
   - Customer IDs `9001`, `9002`, `9003` have `is_honeytoken = TRUE` and attractive synthetic profiles (e.g., VIP/Enterprise).
   - `v_customer_contact_export` explicitly filters `WHERE is_honeytoken = FALSE AND status = 'ACTIVE'` so legitimate bulk exports never trigger false positives.
   - `v_customer_public` and `v_customer_contact` include rows `9001`–`9003` *without* exposing the `is_honeytoken` column so unauthorized targeted lookups or full-table scrapes are trapped and flagged as `CRITICAL` alerts (`HONEYTOKEN_ACCESS`).
4. **Policies & Templates**:
   - Seeded `M01`–`M13` (mandatory guardrails: no raw SQL, filter required on UPDATE/DELETE, crown-jewel block, restricted column block, honeytoken block, row ceiling, mission scope check, etc.) and `S01`–`S08` (scoring/approval policies: DELETE approval, off-hours write, rate spike, sensitive table access, etc.).
   - Seeded `T01`–`T10` covering common read/write business templates aligned with the 7 views and approved write tables.
5. **TiDB Cloud Privilege Requirements**:
   - TiDB Cloud tiers differ on whether the cluster SQL user may `CREATE USER` and `GRANT`. `python -m database.verification.preflight_check` is a read-only check that prints the owner account's effective grants (without changing anything); the setup CLI fails with the database's own error if the owner lacks a privilege.
   - On TiDB Cloud Serverless, user names carry a tenant prefix (`<prefix>.name`); `settings.py` adds it to the service-account names automatically, shortening `guardian_readonly` to `guardian_ro` when needed to respect the 32-character limit.
