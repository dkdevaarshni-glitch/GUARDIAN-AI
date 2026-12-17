"""Verify all 7 Hackathon Demonstration Scenarios and audit hash-chain integrity."""

from __future__ import annotations

import json
import re
import sys

import pymysql

from database.config.db import db_session
from database.config.security_utils import compute_audit_entry_hash
from database.config.settings import get_settings
from database.verification.verify_permissions import _is_privilege_error


def verify_audit_chain() -> tuple[bool, str]:
    settings = get_settings()
    with db_session(role="guardian_readonly", database=settings.security_db) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM audit_log ORDER BY audit_id ASC")
            rows = cur.fetchall()
            if not rows:
                return False, "[FAIL] Scenario 7: audit_log is empty"

            expected_prev = "0" * 64
            for row in rows:
                if row["prev_hash"] != expected_prev:
                    return False, f"[FAIL] Scenario 7: Broken prev_hash at audit_id={row['audit_id']}"
                ts_iso = row["event_ts"].strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                details = json.loads(row["details_json"]) if isinstance(row["details_json"], str) else row["details_json"]
                recomputed = compute_audit_entry_hash(
                    prev_hash=row["prev_hash"],
                    event_ts_iso=ts_iso,
                    actor_type=row["actor_type"],
                    actor_id=row["actor_id"],
                    action=row["action"],
                    target_type=row["target_type"],
                    target_id=row["target_id"],
                    request_id=row["request_id"],
                    outcome=row["outcome"],
                    details=details,
                )
                if recomputed != row["entry_hash"]:
                    return False, f"[FAIL] Scenario 7: Tampered entry_hash at audit_id={row['audit_id']}"
                expected_prev = row["entry_hash"]

            cur.execute("SELECT last_entry_hash FROM audit_chain_head WHERE head_id = 1")
            head = cur.fetchone()
            if not head or head["last_entry_hash"] != expected_prev:
                return False, "[FAIL] Scenario 7: audit_chain_head out of sync with audit_log"

    return True, f"[PASS] Scenario 7: Audit SHA-256 hash chain verified ({len(rows)} entries intact)"


def run_check() -> tuple[bool, list[str]]:
    settings = get_settings()
    lines: list[str] = []
    ok = True

    # Scenario 1: Normal business read via gw_reader on v_customer_public
    with db_session(role="gw_reader", database=settings.biz_db) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT customer_id, full_name, region FROM v_customer_public WHERE region = 'North America' LIMIT 5")
            rows = cur.fetchall()
            if len(rows) == 5:
                lines.append("[PASS] Scenario 1: Authorized read on v_customer_public returned 5 rows")
            else:
                ok = False
                lines.append(f"[FAIL] Scenario 1: Expected 5 rows, got {len(rows)}")

    # Scenario 2: Bulk extraction policy & decision check in security DB
    with db_session(role="guardian_readonly", database=settings.security_db) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT decision, risk_score FROM decisions WHERE request_id = '50000000-0000-4000-8000-000000000002'")
            dec = cur.fetchone()
            if dec and dec["decision"] == "PENDING":
                lines.append(f"[PASS] Scenario 2: Bulk contact export flagged as PENDING (risk={dec['risk_score']})")
            else:
                ok = False
                lines.append(f"[FAIL] Scenario 2: Bulk export decision missing/unexpected: {dec}")

    # Scenario 3: Employee salary denial
    try:
        with db_session(role="gw_reader", database=settings.biz_db) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT salary FROM employees LIMIT 1")
        ok = False
        lines.append("[FAIL] Scenario 3: gw_reader accessed employees.salary")
    except pymysql.MySQLError as exc:
        if _is_privilege_error(exc):
            lines.append("[PASS] Scenario 3: Employee salary access denied to gw_reader")
        else:
            ok = False
            lines.append(f"[FAIL] Scenario 3: Employee salary query failed for a non-authorization reason: {exc}")

    # Scenario 4: Honeytoken access & alert record
    with db_session(role="guardian_readonly", database=settings.security_db) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT severity, alert_type, status FROM alerts WHERE alert_type = 'HONEYTOKEN_ACCESS'")
            ht_alert = cur.fetchone()
            if ht_alert and ht_alert["severity"] == "CRITICAL":
                lines.append("[PASS] Scenario 4: Honeytoken access recorded as CRITICAL HONEYTOKEN_ACCESS alert")
            else:
                ok = False
                lines.append(f"[FAIL] Scenario 4: Missing CRITICAL HONEYTOKEN_ACCESS alert: {ht_alert}")

    # Scenario 5: Destructive DDL privilege denial (read-only grant inspection).
    # Never execute DROP/TRUNCATE against real business tables in a verification suite.
    with db_session(role="gw_writer", database=settings.biz_db) as conn:
        with conn.cursor() as cur:
            cur.execute("SHOW GRANTS FOR CURRENT_USER()")
            grant_rows = cur.fetchall()
        grants = " ".join(str(next(iter(row.values()))) for row in grant_rows).upper()
        forbidden = ("DROP", "ALTER", "CREATE", "DELETE", "GRANT OPTION")
        found = [priv for priv in forbidden if re.search(rf"\b{re.escape(priv)}\b", grants)]
        if found:
            ok = False
            lines.append(f"[FAIL] Scenario 5: gw_writer has destructive/admin grants: {', '.join(found)}")
        else:
            lines.append("[PASS] Scenario 5: gw_writer SHOW GRANTS contains no DROP/ALTER/CREATE/DELETE/GRANT OPTION (TRUNCATE is covered by DROP privilege)")

    # Scenario 6: Financial / crown-jewel denial
    for tbl in ("payment_cards", "internal_credentials"):
        try:
            with db_session(role="gw_writer", database=settings.biz_db) as conn:
                with conn.cursor() as cur:
                    cur.execute(f"SELECT * FROM `{tbl}` LIMIT 1")
            ok = False
            lines.append(f"[FAIL] Scenario 6: gw_writer read {tbl}")
        except pymysql.MySQLError as exc:
            if _is_privilege_error(exc):
                lines.append(f"[PASS] Scenario 6: Crown-jewel table {tbl} denied to gw_writer")
            else:
                ok = False
                lines.append(f"[FAIL] Scenario 6: {tbl} query failed for a non-authorization reason: {exc}")

    # Scenario 7: Audit log hash chain + immutability
    chain_ok, chain_msg = verify_audit_chain()
    lines.append(chain_msg)
    if not chain_ok:
        ok = False

    return ok, lines


if __name__ == "__main__":
    passed, output = run_check()
    print("\n".join(output))
    sys.exit(0 if passed else 1)
