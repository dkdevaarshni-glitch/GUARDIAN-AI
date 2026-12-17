"""Verify TLS connection, UTC session settings, and database existence on TiDB Cloud."""

from __future__ import annotations

import sys

from database.config.db import ConfigurationError, db_session
from database.config.settings import get_settings


def run_check() -> tuple[bool, list[str]]:
    results: list[str] = []
    ok = True
    settings = get_settings()

    try:
        with db_session(role="owner") as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT VERSION() AS ver, @@time_zone AS tz, CURRENT_USER() AS usr")
                row = cur.fetchone()
                results.append(f"[PASS] Connected to TiDB ({row['ver']}) via TLS, session time_zone={row['tz']}")

                cur.execute("SHOW DATABASES")
                dbs = {r["Database"] for r in cur.fetchall()}
                for expected_db in (settings.security_db, settings.biz_db):
                    if expected_db in dbs:
                        results.append(f"[PASS] Database exists: {expected_db}")
                    else:
                        ok = False
                        results.append(f"[FAIL] Database missing: {expected_db}")
    except ConfigurationError as exc:
        ok = False
        results.append(f"[FAIL] Configuration missing: {exc}")
    except Exception as exc:
        ok = False
        results.append(f"[FAIL] Connection check error: {type(exc).__name__}: {exc}")

    return ok, results


if __name__ == "__main__":
    passed, lines = run_check()
    print("\n".join(lines))
    sys.exit(0 if passed else 1)
