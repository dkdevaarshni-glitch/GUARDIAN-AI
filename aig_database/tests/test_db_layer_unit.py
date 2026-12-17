"""Offline unit tests for SQL parser, Argon2id security utils, and deterministic seeds."""

from __future__ import annotations

from pathlib import Path

from database.config.generate_seeds import (
    generate_business_seed_sql,
    write_security_demo_sql_template,
)
from database.config.security_utils import (
    canonical_json,
    compute_audit_entry_hash,
    generate_agent_api_key,
    hash_password,
    verify_agent_api_key,
    verify_password,
)
from database.config.settings import PROJECT_ROOT
from database.migrations.migrator import render_sql_template, split_sql_statements


def test_argon2id_password_hashing_and_verification() -> None:
    hashed = hash_password("GuardianSecret!2026")
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "GuardianSecret!2026")
    assert not verify_password(hashed, "WrongPassword")


def test_agent_api_key_generation_and_verification() -> None:
    pepper = "unit-test-pepper-" + "x" * 32
    raw_key, prefix, key_hash = generate_agent_api_key(pepper)
    assert raw_key.startswith(prefix + "_")
    assert key_hash.startswith("$argon2id$")
    assert verify_agent_api_key(key_hash, raw_key, pepper)
    assert not verify_agent_api_key(key_hash, raw_key + "x", pepper)


def test_audit_hash_chain_determinism() -> None:
    h1 = compute_audit_entry_hash(
        prev_hash="0" * 64,
        event_ts_iso="2026-12-17T09:00:00.000000Z",
        actor_type="AGENT",
        actor_id="ag_1",
        action="REQUEST_ALLOW",
        target_type="VIEW",
        target_id="v_sales_summary",
        request_id="req-1",
        outcome="EXECUTED",
        details={"b": 2, "a": 1},
    )
    h2 = compute_audit_entry_hash(
        prev_hash="0" * 64,
        event_ts_iso="2026-12-17T09:00:00.000000Z",
        actor_type="AGENT",
        actor_id="ag_1",
        action="REQUEST_ALLOW",
        target_type="VIEW",
        target_id="v_sales_summary",
        request_id="req-1",
        outcome="EXECUTED",
        details={"a": 1, "b": 2},
    )
    assert h1 == h2
    assert len(h1) == 64
    assert canonical_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'


def test_sql_splitter_parses_all_schema_and_view_files() -> None:
    for rel in (
        "database/security-db/01_schema.sql",
        "database/security-db/03_seed_policies_catalog.sql",
        "database/business-db/01_schema.sql",
        "database/business-db/02_views.sql",
        "database/business-db/05_honeytokens.sql",
    ):
        stmts = split_sql_statements((PROJECT_ROOT / rel).read_text(encoding="utf-8"))
        assert len(stmts) >= 1, f"No statements parsed from {rel}"


def test_render_sql_template_escapes_quotes() -> None:
    out = render_sql_template("SELECT '${VAL}'", {"VAL": "p@ss'word"})
    assert out == "SELECT 'p@ss''word'"


def test_deterministic_seed_sql_reproducible(tmp_path: Path) -> None:
    p1 = generate_business_seed_sql(seed=20261217, output_path=tmp_path / "seed1.sql")
    p2 = generate_business_seed_sql(seed=20261217, output_path=tmp_path / "seed2.sql")
    assert p1.read_text(encoding="utf-8") == p2.read_text(encoding="utf-8")

    sec_tmpl = write_security_demo_sql_template(output_path=tmp_path / "sec.sql")
    assert "${ADMIN_PASSWORD_HASH}" in sec_tmpl.read_text(encoding="utf-8")


def test_live_permission_verifiers_do_not_drop_or_truncate_real_tables() -> None:
    permissions = (PROJECT_ROOT / "database/verification/verify_permissions.py").read_text(encoding="utf-8")
    scenarios = (PROJECT_ROOT / "database/verification/verify_scenarios.py").read_text(encoding="utf-8")
    combined = permissions + "\n" + scenarios
    assert "DROP TABLE orders" not in combined
    assert "DROP TABLE `" not in combined
    assert "TRUNCATE TABLE `" not in combined
    assert "SHOW GRANTS FOR CURRENT_USER()" in combined


def _grants(rel: str) -> list[str]:
    text = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
    return [line for line in text.splitlines() if line.strip().upper().startswith(("GRANT", "REVOKE"))]


def test_guardian_app_cannot_mutate_policy_configuration() -> None:
    lines = _grants("database/security-db/02_roles_and_grants.sql")
    assert not any(line.upper().startswith("REVOKE") for line in lines), "REVOKE of never-granted privileges fails on MySQL/TiDB"
    for table in ("role_ceilings", "query_templates", "column_catalog", "policies"):
        table_grants = [l for l in lines if f"ai_guardian_security.{table} " in l]
        assert table_grants == [f"GRANT SELECT ON ai_guardian_security.{table} TO '${{TIDB_GUARDIAN_APP_USER}}'@'%';"]


def test_append_only_tables_have_no_update_or_delete_grant() -> None:
    lines = _grants("database/security-db/02_roles_and_grants.sql")
    for table in ("audit_log", "executions"):
        grants = [l for l in lines if f"ai_guardian_security.{table} " in l]
        assert len(grants) == 1 and "SELECT, INSERT ON" in grants[0]
        assert "UPDATE" not in grants[0] and "DELETE" not in grants[0]


def test_no_grant_anywhere_contains_delete_drop_alter_or_grant_option() -> None:
    for rel in ("database/security-db/02_roles_and_grants.sql", "database/business-db/03_roles_and_grants.sql"):
        for line in _grants(rel):
            privileges = line.upper().split(" ON ")[0].replace("GRANT", "").split(",")
            privileges = {p.strip() for p in privileges}
            assert privileges <= {"SELECT", "INSERT", "UPDATE"}, (rel, line)
            assert "WITH GRANT OPTION" not in line.upper() and "*.*" not in line, (rel, line)


def test_business_grants_protect_crown_jewels_and_employees() -> None:
    lines = _grants("database/business-db/03_roles_and_grants.sql")
    joined = "\n".join(lines)
    for protected in ("employees", "payment_cards", "internal_credentials", "ai_guardian_security"):
        assert protected not in joined
    reader = [l for l in lines if "${TIDB_GW_READER_USER}" in l]
    assert len(reader) == 7 and all(" ai_guardian_biz.v_" in l and l.startswith("GRANT SELECT ON") for l in reader)
    writer = [l for l in lines if "${TIDB_GW_WRITER_USER}" in l]
    assert {l.split(" ON ")[1].split(" TO ")[0] for l in writer} == {
        "ai_guardian_biz.customers", "ai_guardian_biz.products", "ai_guardian_biz.orders", "ai_guardian_biz.order_items",
    }


def test_no_hardcoded_default_secrets_in_source() -> None:
    forbidden = ("GuardianAdmin!", "GuardianMgr!", "GuardianApprove!", "GuardianAudit!", "dev-pepper-replace-in-prod")
    for path in PROJECT_ROOT.rglob("*"):
        if path.suffix in {".py", ".sql", ".md", ".example"} and ".venv" not in path.parts and path.name != "test_db_layer_unit.py":
            text = path.read_text(encoding="utf-8", errors="ignore")
            for token in forbidden:
                assert token not in text, f"hard-coded default secret {token!r} in {path}"


def test_provisioning_refuses_placeholders_and_weak_secrets(monkeypatch) -> None:
    import pytest
    from database.config.settings import require_provisioning_secrets

    for name in ("TIDB_OWNER_PASSWORD", "TIDB_GUARDIAN_APP_PASSWORD", "TIDB_GUARDIAN_READONLY_PASSWORD",
                 "TIDB_GW_READER_PASSWORD", "TIDB_GW_WRITER_PASSWORD", "DEMO_ADMIN_PASSWORD",
                 "DEMO_MANAGER_PASSWORD", "DEMO_APPROVER_PASSWORD", "DEMO_AUDITOR_PASSWORD"):
        monkeypatch.setenv(name, "A-strong-password-123!")
    monkeypatch.setenv("API_KEY_PEPPER", "p" * 64)
    require_provisioning_secrets()  # all good

    monkeypatch.setenv("API_KEY_PEPPER", "REPLACE_WITH_64_CHAR_HEX_PEPPER")
    with pytest.raises(SystemExit):
        require_provisioning_secrets()
    monkeypatch.setenv("API_KEY_PEPPER", "p" * 64)
    monkeypatch.setenv("TIDB_GW_WRITER_PASSWORD", "short")
    with pytest.raises(SystemExit):
        require_provisioning_secrets()


def test_agent_key_requires_strong_pepper() -> None:
    import pytest

    with pytest.raises(ValueError):
        generate_agent_api_key("too-short")

def test_env_files_are_never_shipped() -> None:
    ignore = (PROJECT_ROOT / ".gitignore").read_text(encoding="utf-8")

    assert ".env" in ignore
    assert ".venv/" in ignore
    assert "!.env.example" in ignore

    assert (PROJECT_ROOT / ".env.example").exists()

def test_committed_business_seed_matches_generator(tmp_path: Path) -> None:
    fresh = generate_business_seed_sql(seed=20261217, output_path=tmp_path / "fresh.sql").read_text(encoding="utf-8")
    committed = (PROJECT_ROOT / "database/business-db/04_seed_data.sql").read_text(encoding="utf-8")
    assert fresh.replace("\r\n", "\n") == committed.replace("\r\n", "\n")


def test_permission_error_classifier_rejects_non_authorization_errors() -> None:
    from database.verification.verify_permissions import _is_privilege_error

    class FakeDBError(Exception):
        pass

    denied = FakeDBError(1142, "SELECT command denied")
    missing_table = FakeDBError(1146, "Table does not exist")
    assert _is_privilege_error(denied)
    assert not _is_privilege_error(missing_table)



def test_column_catalog_covers_every_business_column() -> None:
    import re

    schema = (PROJECT_ROOT / "database/business-db/01_schema.sql").read_text(encoding="utf-8")
    actual: set[tuple[str, str]] = set()
    for match in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\n\) ENGINE", schema, re.S):
        table, body = match.groups()
        for line in body.splitlines():
            col = re.match(r"\s{4}([a-z_0-9]+)\s+[A-Z]", line)
            if col and col.group(1).upper() not in {"PRIMARY", "UNIQUE", "KEY", "CONSTRAINT"}:
                actual.add((table, col.group(1)))
    seed = (PROJECT_ROOT / "database/security-db/03_seed_policies_catalog.sql").read_text(encoding="utf-8")
    catalogued = set(re.findall(r"\('ai_guardian_biz', '(\w+)', '(\w+)'", seed))
    assert actual and actual == catalogued, (sorted(actual - catalogued), sorted(catalogued - actual))


def test_catalog_never_exposes_restricted_columns() -> None:
    import re

    seed = (PROJECT_ROOT / "database/security-db/03_seed_policies_catalog.sql").read_text(encoding="utf-8")
    for m in re.finditer(r"\('ai_guardian_biz', '(\w+)', '(\w+)', '[^']*', '(RESTRICTED|CROWN_JEWEL)', .*?, (TRUE|FALSE), (TRUE|FALSE), (TRUE|FALSE), '", seed):
        assert m.group(4) == m.group(5) == m.group(6) == "FALSE", m.group(0)[:80]


def test_data_dictionary_is_in_sync_with_schema() -> None:
    from database.config.generate_docs import OUTPUT, build_document

    assert OUTPUT.read_text(encoding="utf-8").replace("\r\n", "\n") == build_document(), (
        "docs/DATA_DICTIONARY.md is stale; run: python -m database.config.generate_docs"
    )
