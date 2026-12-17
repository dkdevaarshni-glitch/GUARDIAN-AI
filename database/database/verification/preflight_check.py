"""Read-only preflight check for .env, CA cert, TiDB connection, and account privileges.

NEVER prints passwords, secret values, or raw connection strings.
NEVER executes DDL, DML, CREATE USER, or destructive statements.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pymysql

from database.config.db import ConfigurationError, get_connection
from database.config.settings import PROJECT_ROOT, get_settings

REQUIRED_VARS = [
    "TIDB_HOST",
    "TIDB_PORT",
    "TIDB_SSL_CA",
    "TIDB_SSL_VERIFY_CERT",
    "TIDB_SSL_VERIFY_IDENTITY",
    "TIDB_SECURITY_DB",
    "TIDB_BIZ_DB",
    "TIDB_OWNER_USER",
    "TIDB_OWNER_PASSWORD",
    "TIDB_GUARDIAN_APP_USER",
    "TIDB_GUARDIAN_APP_PASSWORD",
    "TIDB_GUARDIAN_READONLY_USER",
    "TIDB_GUARDIAN_READONLY_PASSWORD",
    "TIDB_GW_READER_USER",
    "TIDB_GW_READER_PASSWORD",
    "TIDB_GW_WRITER_USER",
    "TIDB_GW_WRITER_PASSWORD",
    "SEED_RANDOM_SEED",
    "DEMO_ADMIN_PASSWORD",
    "DEMO_MANAGER_PASSWORD",
    "DEMO_APPROVER_PASSWORD",
    "DEMO_AUDITOR_PASSWORD",
    "API_KEY_PEPPER",
]


def _is_placeholder(val: str | None) -> bool:
    if not val or not val.strip():
        return True
    upper = val.strip().upper()
    return "REPLACE_WITH" in upper or upper.startswith("YOUR_")


def main() -> int:
    env_path = PROJECT_ROOT / ".env"
    print(f"1. .env file present: {env_path.exists()}")

    settings = get_settings()
    missing_or_placeholder: list[str] = []
    for var in REQUIRED_VARS:
        val = os.getenv(var)
        status = "MISSING/PLACEHOLDER" if _is_placeholder(val) else "SET"
        if status != "SET":
            missing_or_placeholder.append(var)
        print(f"   - {var}: {status}")

    ca_cfg = Path(settings.ssl_ca)
    if not ca_cfg.is_absolute():
        ca_cfg = PROJECT_ROOT / ca_cfg
    resolved_ca = settings.resolve_ssl_ca()
    ca_readable = False
    if ca_cfg.exists():
        try:
            with ca_cfg.open("rb") as fh:
                ca_readable = len(fh.read(64)) > 0
        except OSError:
            ca_readable = False
    print(f"\n2. SSL & CA verification:")
    print(f"   - Configured TIDB_SSL_CA exists: {ca_cfg.exists()} ({ca_cfg.name})")
    print(f"   - Configured TIDB_SSL_CA readable: {ca_readable}")
    print(f"   - Resolved CA path exists: {Path(resolved_ca).exists()}")
    print(f"   - TIDB_SSL_VERIFY_CERT: {settings.ssl_verify_cert}")
    print(f"   - TIDB_SSL_VERIFY_IDENTITY: {settings.ssl_verify_identity}")

    print("\n3. TiDB Cloud Connection & Privilege Check:")
    try:
        conn = get_connection(role="owner", database=None, settings=settings, autocommit=True)
    except ConfigurationError as exc:
        print(f"   [BLOCKED] {exc}")
        return 1
    except Exception as exc:
        print(f"   [FAIL] Connection error: {type(exc).__name__}: {exc}")
        return 1

    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT VERSION() AS ver, @@version_comment AS comment, "
                "@@time_zone AS tz, CURRENT_USER() AS cur_user, DATABASE() AS cur_db, @@hostname AS host_node"
            )
            info = cur.fetchone()
            print(f"   [PASS] Connected! Version={info['ver']} ({info['comment']})")
            print(f"   - Authenticated SQL user: {info['cur_user']}")
            print(f"   - Current database: {info['cur_db']}")
            print(f"   - Cluster node hostname: {info['host_node']} | Session TZ: {info['tz']}")

            cur.execute("SHOW VARIABLES LIKE 'tidb_enable_check_constraint'")
            chk_var = cur.fetchone()
            print(f"   - tidb_enable_check_constraint: {chk_var['Value'] if chk_var else 'UNSUPPORTED/ABSENT'}")

            cur.execute("SHOW DATABASES")
            existing_dbs = sorted(r["Database"] for r in cur.fetchall())
            print(f"   - Existing databases ({len(existing_dbs)}): {', '.join(existing_dbs)}")
            for target_db in (settings.security_db, settings.biz_db):
                print(f"   - Target DB `{target_db}` already exists: {target_db in existing_dbs}")

            cur.execute("SHOW GRANTS FOR CURRENT_USER()")
            grants = [list(r.values())[0] for r in cur.fetchall()]
            print("   - Current account grants:")
            for g in grants:
                print(f"     * {g}")

            grants_joined = " ".join(grants).upper()
            has_create_db = ("ALL PRIVILEGES" in grants_joined) or ("CREATE" in grants_joined)
            has_create_user = ("ALL PRIVILEGES" in grants_joined) or ("CREATE USER" in grants_joined)
            has_grant_opt = "WITH GRANT OPTION" in grants_joined
            print(f"   - Can CREATE DATABASE/TABLES: {has_create_db}")
            print(f"   - Can CREATE USER: {has_create_user}")
            print(f"   - Has GRANT OPTION: {has_grant_opt}")
    except pymysql.MySQLError as exc:
        print(f"   [FAIL] Metadata query error: {exc}")
        return 1
    finally:
        conn.close()

    return 0 if not missing_or_placeholder else 2


if __name__ == "__main__":
    raise SystemExit(main())
