# AI Guardian – Database Layer (TiDB Cloud)

Database implementation for **AI Guardian**, the security middleware that sits between AI agents and a company database.
It provisions two isolated TiDB Cloud databases:

- **`ai_guardian_security`** – 20 tables (18 core security entities + `audit_chain_head` + `schema_migrations`): users, agents, missions, requests, decisions, approvals, tickets, executions, alerts, policies, column catalog and a SHA-256 hash-chained audit log.
- **`ai_guardian_biz`** – 7 tables of synthetic company data (two are crown-jewel tables), 7 protective views, and 3 honeytoken customers (`9001`–`9003`).

Four least-privilege service accounts (`guardian_app`, `guardian_readonly`, `gw_reader`, `gw_writer`) are created by the setup CLI. AI agents and the frontend never receive database credentials.

## Project structure

```text
aig_database/
├── database/
│   ├── security-db/   01_schema, 02_roles_and_grants, 03_seed_policies_catalog, 04_seed_demo_users_agents (generated template)
│   ├── business-db/   01_schema, 02_views, 03_roles_and_grants, 04_seed_data (generated), 05_honeytokens
│   ├── migrations/    migrator.py (SQL runner, checksum tracking)
│   ├── config/        settings, db (TLS + audit writer), security_utils (Argon2id), generate_seeds, generate_docs, cli
│   └── verification/  verify_* scripts, scenarios.sql, run_all_tests.py, preflight_check.py
├── docs/              ARCHITECTURE, ER_DIAGRAM, DATA_DICTIONARY (generated), SECURITY, INTEGRATION, REQUIREMENTS_CHECKLIST, TEST_REPORT
├── tests/             offline unit tests (no database needed)
├── certs/ca.pem       public root CA bundle used to verify the TiDB Cloud TLS connection
├── .env.example       configuration template (copy to .env)
└── requirements.txt
```

## Setup

1. Copy `.env.example` to `.env` and fill in every value. **There are no default passwords:** setup refuses to run while any secret is a placeholder, a service/demo password is shorter than 12 characters, or `API_KEY_PEPPER` is shorter than 32 characters. Generate a pepper with:
   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
2. Install dependencies:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
3. Optional read-only preflight (never prints secrets, never changes anything):
   ```powershell
   python -m database.verification.preflight_check
   ```
4. Create schemas, views, seed data, honeytokens and service accounts:
   ```powershell
   python -m database.config.cli init
   ```
   Newly issued agent API keys are printed **once**; store them securely.
5. Run the verification suite (non-destructive; never drops or truncates tables):
   ```powershell
   python -m database.verification.run_all_tests
   ```

## Other commands

| Command | Purpose |
|---|---|
| `python -m database.config.cli apply-grants` | Re-apply service-account passwords and grants from `.env` (no schema or data change) |
| `python -m database.config.cli rotate-demo-credentials` | Refresh demo-user password hashes and rotate demo agent API keys |
| `python -m database.config.cli status` | List databases, tables and views |
| `python -m database.config.cli reset-demo --confirm` | **Destructive:** drop and recreate both databases (demo use only) |
| `python -m database.config.generate_docs` | Regenerate `docs/DATA_DICTIONARY.md` from the schema |
| `python -m pytest tests -q` | Offline unit tests |

## Security notes for integrators

- Never commit or share `.env`; it is git-ignored. Share `.env.example` only.
- `gw_reader` can only `SELECT` from the 7 views. `gw_writer` has table-level `SELECT, INSERT, UPDATE` on `customers`, `products`, `orders` and `order_items`; TiDB table grants cannot restrict columns, so the Secure Gateway **must** enforce `column_catalog` (deny-by-default) and be the only holder of `gw_writer` credentials. See `docs/DATABASE_SECURITY.md` (section 5, residual risks) before integration.
- Backend integration contract: `docs/DATABASE_INTEGRATION.md`.
- Verification status and what was tested where: `docs/TEST_REPORT.md`.
