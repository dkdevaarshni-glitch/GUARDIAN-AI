# AI Guardian Database Layer

Implements the **Security State Database** (`ai_guardian_security`) and the **Company Business Database** (`ai_guardian_biz`) on TiDB Cloud (MySQL 8.0 compatible). See the top-level `README.md` for setup and `docs/` for the architecture, data dictionary, security model and integration contract.

- `security-db/` – schema, roles/grants, policy and column-catalog seeds, demo users/agents template.
- `business-db/` – schema, 7 protective views, roles/grants, deterministic synthetic data, honeytokens.
- `migrations/` – SQL runner with checksum tracking in `schema_migrations`.
- `config/` – settings loader, TLS connection helper and audit writer, Argon2id utilities, seed and doc generators, setup CLI.
- `verification/` – automated checks (`run_all_tests.py` runs them all).
