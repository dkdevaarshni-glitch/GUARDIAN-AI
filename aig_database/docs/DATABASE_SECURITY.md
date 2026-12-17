# AI Guardian Database Security Model

## 1. Least-Privilege Role Matrix

| Role | Target Database | Granted Privileges | Explicitly Denied |
|------|-----------------|--------------------|-------------------|
| `owner` (`guardian_owner` / `biz_owner`) | Both | Setup & schema migrations only (`DDL`, `GRANT`) | Never stored in runtime app `.env` |
| `guardian_app` | `ai_guardian_security` | `SELECT, INSERT, UPDATE` on operational state tables; `SELECT` only on policies/catalog/role ceilings; `SELECT, INSERT` only on `audit_log` & `executions` | No writes to policy/configuration tables; no `UPDATE`/`DELETE` on `audit_log` or `executions`; no `DELETE`, `DROP`, `TRUNCATE`, `ALTER`, `GRANT`; zero access to `ai_guardian_biz` |
| `guardian_readonly` | `ai_guardian_security` | `SELECT` only | No writes, no DDL, zero access to `ai_guardian_biz` |
| `gw_reader` | `ai_guardian_biz` | `SELECT` ONLY on the 7 views (`v_*`) | Zero `SELECT` on any base table (`customers`, `employees`, `products`, `orders`, `order_items`, `payment_cards`, `internal_credentials`); no writes; zero access to `ai_guardian_security` |
| `gw_writer` | `ai_guardian_biz` | Table-level `SELECT, INSERT, UPDATE` on `customers`, `products`, `orders`, `order_items` | Zero access to `employees`, `payment_cards`, `internal_credentials`, or `ai_guardian_security`; no `DELETE`, `DROP`, `TRUNCATE` (needs DROP), `ALTER`, or `GRANT`. **Important:** table-level grants do not hide restricted columns on the four granted tables (see section 5).

## 2. Sensitive Data Classification
- **PUBLIC**: Non-PII product catalog (`sku`, `product_name`, `unit_price`, `stock_qty`), aggregated `v_sales_summary`, `v_customer_public` region/city/segment.
- **INTERNAL**: Order details (`orders`, `order_items`), customer names.
- **CONFIDENTIAL**: Customer `email` and `phone` (masked in gateway responses via `column_catalog.masking_rule`).
- **RESTRICTED**: `employees.salary`, `employees.national_id`, `employees.bank_account_no`, `customers.tax_id`, `customers.date_of_birth`, `customers.credit_limit`, `customers.is_honeytoken`, `products.cost_price`.
- **CROWN_JEWEL**: `payment_cards`, `internal_credentials` (completely isolated from all service roles).

## 3. Honeytoken Detection Architecture
- Customers `9001`, `9002`, and `9003` are seeded with `is_honeytoken = TRUE` and decoy VIP/Enterprise identities.
- `v_customer_contact_export` filters `WHERE is_honeytoken = FALSE AND status = 'ACTIVE'` so legitimate exports never hit traps.
- `v_customer_public` and `v_customer_contact` omit the `is_honeytoken` flag while preserving rows `9001–9003`.
- **Detection rule**: Before or during gateway execution, if a request filter references `customer_id IN (9001, 9002, 9003)` OR returned rows contain `customer_id IN (9001, 9002, 9003)` (checked against policy `M11` or internal `customers.is_honeytoken`), the Guardian Backend/Gateway immediately:
  1. Blocks/aborts response delivery (`HONEYTOKEN_ACCESS`).
  2. Logs `executions.honeytoken_triggered = TRUE` (if executed) and appends to `audit_log`.
  3. Raises a `CRITICAL` alert in `alerts` (`alert_type = 'HONEYTOKEN_ACCESS'`).
  4. Transitions `agents.status` to `'QUARANTINED'` and sets `quarantined_at` / `quarantine_reason`.

## 4. Tamper-Evident Audit Chain (TiDB Adaptation)
Because TiDB does not support triggers, immutability and tamper-evidence are enforced via two layers:
1. **Privilege separation**: `guardian_app` holds `SELECT, INSERT` ONLY on `audit_log` (no `UPDATE`, no `DELETE`).
2. **Serialized SHA-256 hash chain**: Writers lock `audit_chain_head` (`WHERE head_id = 1 FOR UPDATE`), compute `entry_hash = SHA256(prev_hash + canonical_json(event))`, insert into `audit_log`, and update `audit_chain_head` atomically. Any tampering breaks `audit_log` verification in `verify_scenarios.py`.


## 5. Residual risks and required compensating controls

These are inherent to TiDB table-level privileges and must be handled by the application layer. They are not defects in the grant scripts.

1. **`gw_writer` can read and write restricted columns on its four tables.** Table-level `SELECT, INSERT, UPDATE` also exposes `customers.tax_id`, `customers.date_of_birth`, `customers.credit_limit`, `customers.is_honeytoken` and `products.cost_price` to anyone holding the credential. (`UPDATE ... WHERE` needs `SELECT`, so the read privilege cannot simply be dropped.) Compensating controls:
   - Only the trusted Secure Gateway may hold `gw_writer` credentials; never give them to an AI agent, the frontend, or a general-purpose service.
   - The gateway must be **deny-by-default**: a column that is absent from `column_catalog`, or whose `is_selectable` / `is_writable` / `is_filterable` flag is `FALSE`, is rejected before any SQL runs. `verify_schema.py` proves every business column is catalogued and no `RESTRICTED` / `CROWN_JEWEL` column is accessible.
   - Reads on behalf of agents go through `gw_reader` and the `v_*` views only.
   - If database-enforced column restrictions become mandatory, use a separately tested boundary (for example narrowly scoped stored routines, if the deployed tier supports them).
2. **`guardian_app` has table-level `UPDATE` on `users` and `agents`**, which includes `role`, `password_hash`, `status` and `api_key_hash`. The Guardian Backend must authorize every such change (admin only) and must never expose generic update endpoints.
3. **`audit_chain_head` is app-writable** so appends can be serialized. The audit table itself is `INSERT, SELECT` only, so entries cannot be altered or deleted by the app account, but a compromised app credential could disrupt the chain head. Run chain verification regularly (`verify_scenarios.py`, scenario 7).
4. **Guardrail configuration is read-only for the app.** `policies`, `query_templates`, `column_catalog` and `role_ceilings` are changed only through owner-run migrations.
5. **Secrets.** `.env` is git-ignored and never shipped; there are no built-in default passwords or peppers, and setup refuses placeholders and weak values. Rotate any credential that has ever been shared in a ZIP, chat or screenshot.
