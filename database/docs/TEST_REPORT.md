# AI Guardian Database – Test Report

Report date: 2026-12-17. This report states exactly what was run, where, and what is still open.

## 1. Summary

| Layer | Environment | Result |
|---|---|---|
| Offline unit tests (`pytest tests`) | Python 3.12, no database | **20 / 20 pass** |
| Full provisioning + verification suite | **MariaDB 10.11** (MySQL-compatible engine, no TLS) | **83 / 83 checks pass**, 0 fail (run twice) |
| Idempotency (re-run `init`, `apply-grants` twice, `rotate-demo-credentials`) | MariaDB 10.11 | Pass; no duplicate rows, audit chain intact |
| Same suite on **TiDB Cloud** | Your cluster | **Pending: must be run by the project owner (section 4)** |

MariaDB is not TiDB. It validates the SQL syntax, schema, views, seed data, grants, privilege denials and hash-chain logic end to end, but TiDB-specific behaviour (section 3) can only be confirmed on the real cluster. No TiDB result is claimed here.

## 2. What was verified

**Offline unit tests (20).** Argon2id password and API-key hashing (including weak-pepper rejection); deterministic audit hash; SQL statement splitter and template escaping; deterministic seed generation and agreement between the committed seed file and the generator; grant scripts contain only `SELECT/INSERT/UPDATE`, no `REVOKE`, no `DELETE/DROP/ALTER/GRANT OPTION`; policy and guardrail tables are read-only for `guardian_app`; `audit_log` and `executions` are append-only; `gw_reader` is limited to the 7 views and `gw_writer` to 4 tables with no access to `employees`, crown jewels or the security DB; no hard-coded secrets in source; provisioning rejects placeholders and weak secrets; `.env` / `.venv` are not shipped; every business column is in `column_catalog` and no restricted or crown-jewel column is accessible; the data dictionary matches the schema.

**Live-engine suite (83 checks per run).**

| Suite | Checks |
|---|---|
| 1. Connection and databases | 3 |
| 2. Schema, constraints, seed counts, catalog coverage | 20 |
| 3. Protective views (no restricted columns, row counts) | 8 |
| 4. Honeytokens (9001–9003 present, excluded from export view, kept in contact view) | 3 |
| 5. Role permissions: 41 allowed/denied checks across the four service accounts, plus 1 advisory warning (gateway must enforce columns) | 41 |
| 6. Demo scenarios 1–7 and audit hash chain | 8 |

**Seed-data integrity (SQL queries, all 0 violations):** order totals equal line-item sums; every order has items; order region equals customer region; item prices equal product prices; cost never exceeds price; no honeytoken has orders; masked card numbers are synthetic and non-PAN; every `query_templates` target exists; every catalogued column exists.

## 3. Known differences to watch on TiDB Cloud

1. `CHECK` constraints: enforced only when `tidb_enable_check_constraint` is on; `verify_schema.py` proves enforcement and fails loudly if the tier ignores them.
2. Privilege error codes differ slightly (for example 1142 vs 8121); the verifier accepts both.
3. `CREATE USER` / `GRANT` must be allowed for the owner account; on Serverless, service-user names carry a tenant prefix (handled in `settings.py`).
4. `SHOW GRANTS` output format may differ; the forbidden-privilege checks match whole words in the text.
5. `SQL SECURITY DEFINER` views must keep working for `gw_reader` without base-table access (checked by suite 5).

## 4. Run on TiDB Cloud (project owner)

```powershell
python -m database.verification.preflight_check
python -m database.config.cli init            # first time, or: apply-grants (existing databases)
python -m database.verification.run_all_tests
```

Record the outcome here before presenting results as TiDB-verified:

| Date | Cluster / tier | Overall result | Failing checks (if any) |
|---|---|---|---|
| | | | |

Do not run `reset-demo` against a cluster that holds data you want to keep.

## 5. Open items outside this module

- Secure Gateway column validation (deny-by-default against `column_catalog`) and its integration tests belong to the backend team; see `docs/DATABASE_SECURITY.md` section 5.
