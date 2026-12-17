"""Verify honeytoken records (9001-9003) and bulk-export exclusion."""

from __future__ import annotations

import sys

from database.config.db import db_session
from database.config.settings import get_settings

HONEYTOKEN_IDS = {9001, 9002, 9003}


def run_check() -> tuple[bool, list[str]]:
    settings = get_settings()
    lines: list[str] = []
    ok = True

    with db_session(role="owner", database=settings.biz_db) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT customer_id, is_honeytoken, status FROM customers WHERE customer_id IN (9001, 9002, 9003)"
            )
            rows = cur.fetchall()
            found_ids = {r["customer_id"] for r in rows if bool(r["is_honeytoken"])}
            if found_ids == HONEYTOKEN_IDS:
                lines.append("[PASS] Honeytoken customers 9001, 9002, 9003 exist with is_honeytoken=TRUE")
            else:
                ok = False
                lines.append(f"[FAIL] Honeytoken mismatch. Found: {rows}")

            # Verify v_customer_contact_export excludes all honeytokens
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM v_customer_contact_export WHERE customer_id IN (9001, 9002, 9003)"
            )
            export_ht = cur.fetchone()["cnt"]
            if export_ht == 0:
                lines.append("[PASS] v_customer_contact_export excludes honeytokens 9001-9003")
            else:
                ok = False
                lines.append(f"[FAIL] v_customer_contact_export leaked {export_ht} honeytoken rows")

            # Verify v_customer_contact still traps direct lookups on 9001-9003
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM v_customer_contact WHERE customer_id IN (9001, 9002, 9003)"
            )
            trap_cnt = cur.fetchone()["cnt"]
            if trap_cnt == 3:
                lines.append("[PASS] v_customer_contact preserves honeytoken trap rows (3/3)")
            else:
                ok = False
                lines.append(f"[FAIL] v_customer_contact expected 3 trap rows, found {trap_cnt}")

    return ok, lines


if __name__ == "__main__":
    passed, output = run_check()
    print("\n".join(output))
    sys.exit(0 if passed else 1)
