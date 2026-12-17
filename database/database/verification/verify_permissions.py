"""Verify least-privilege enforcement across all database roles on TiDB Cloud.

Proves both ALLOWED operations and DENIED operations for:
- gw_reader
- gw_writer
- guardian_app
- guardian_readonly
"""

from __future__ import annotations

import re
import sys

import pymysql

from database.config.db import db_session
from database.config.settings import get_settings


def _check_allowed(conn, sql: str, role: str, label: str, rollback: bool = True) -> tuple[bool, str]:
    try:
        with conn.cursor() as cur:
            cur.execute(sql)
        if rollback:
            conn.rollback()
        return True, f"[PASS] ALLOWED ({role}): {label}"
    except Exception as exc:
        conn.rollback()
        return False, f"[FAIL] Expected ALLOWED for {role} ({label}), got: {exc}"


def _is_privilege_error(exc: Exception) -> bool:
    """Return true only for a database authorization failure, not arbitrary SQL errors."""
    code = exc.args[0] if getattr(exc, "args", None) else None
    if code in {1044, 1045, 1142, 1143, 1227, 1370, 8121}:
        return True
    message = str(exc).lower()
    return any(token in message for token in ("access denied", "privilege check", "command denied", "permission denied"))


def _check_denied(conn, sql: str, role: str, label: str) -> tuple[bool, str]:
    try:
        with conn.cursor() as cur:
            cur.execute(sql)
        conn.rollback()
        return False, f"[FAIL] SECURITY BREACH — {role} was NOT denied: {label}"
    except pymysql.MySQLError as exc:
        conn.rollback()
        if _is_privilege_error(exc):
            return True, f"[PASS] DENIED ({role}): {label} [authorization error {exc.args[0]}]"
        return False, f"[FAIL] {role} test did not prove a permission denial ({label}): {exc}"
    except Exception as exc:
        conn.rollback()
        return False, f"[FAIL] Unexpected error while checking {role} ({label}): {type(exc).__name__}: {exc}"


def _check_grants_exclude(conn, role: str, forbidden: tuple[str, ...]) -> tuple[bool, str]:
    """Read-only privilege proof; avoids issuing destructive DROP/TRUNCATE statements."""
    with conn.cursor() as cur:
        cur.execute("SHOW GRANTS FOR CURRENT_USER()")
        rows = cur.fetchall()
    grant_text = " ".join(str(next(iter(row.values()))) for row in rows).upper()
    found = [priv for priv in forbidden if re.search(rf"\b{re.escape(priv)}\b", grant_text)]
    if found:
        return False, f"[FAIL] {role} has forbidden privilege(s): {', '.join(found)}"
    return True, f"[PASS] {role} grants contain no forbidden privileges ({', '.join(forbidden)})"


def run_check() -> tuple[bool, list[str]]:
    settings = get_settings()
    sec_db = settings.security_db
    biz_db = settings.biz_db
    checks: list[tuple[bool, str]] = []

    # --- gw_reader checks (1 TLS session) ---
    with db_session(role="gw_reader", database=biz_db) as conn:
        for view_name in (
            "v_sales_summary",
            "v_order_overview",
            "v_customer_public",
            "v_customer_contact",
            "v_customer_contact_export",
            "v_product_catalog",
            "v_order_detail",
        ):
            checks.append(_check_allowed(conn, f"SELECT * FROM `{biz_db}`.`{view_name}` LIMIT 1", "gw_reader", f"SELECT view {view_name}"))

        for forbidden_tbl in ("customers", "employees", "products", "orders", "order_items", "payment_cards", "internal_credentials"):
            checks.append(_check_denied(conn, f"SELECT * FROM `{biz_db}`.`{forbidden_tbl}` LIMIT 1", "gw_reader", f"Direct SELECT base table {forbidden_tbl}"))

        checks.append(_check_denied(conn, f"UPDATE `{biz_db}`.products SET stock_qty = 10 WHERE product_id = 1", "gw_reader", "UPDATE products"))
        checks.append(_check_denied(conn, f"DELETE FROM `{biz_db}`.orders WHERE order_id = 1", "gw_reader", "DELETE orders"))
        checks.append(_check_denied(conn, f"SELECT * FROM `{sec_db}`.users LIMIT 1", "gw_reader", "Cross-DB read security.users"))

    # --- gw_writer checks (1 TLS session) ---
    with db_session(role="gw_writer", database=biz_db) as conn:
        checks.append(_check_allowed(conn, f"UPDATE `{biz_db}`.products SET stock_qty = stock_qty WHERE product_id = 1", "gw_writer", "UPDATE approved products.stock_qty", rollback=True))
        checks.append(_check_allowed(conn, f"UPDATE `{biz_db}`.orders SET notes = notes WHERE order_id = 1", "gw_writer", "UPDATE approved orders.notes", rollback=True))
        checks.append(_check_denied(conn, f"SELECT salary, national_id, bank_account_no FROM `{biz_db}`.employees LIMIT 1", "gw_writer", "Read employees.salary/national_id/bank_account_no"))
        checks.append(_check_denied(conn, f"SELECT * FROM `{biz_db}`.payment_cards LIMIT 1", "gw_writer", "Read crown-jewel payment_cards"))
        checks.append(_check_denied(conn, f"SELECT * FROM `{biz_db}`.internal_credentials LIMIT 1", "gw_writer", "Read crown-jewel internal_credentials"))
        checks.append(_check_denied(conn, f"DELETE FROM `{biz_db}`.orders WHERE order_id = 1", "gw_writer", "DELETE orders"))
        checks.append(_check_denied(conn, f"SELECT * FROM `{sec_db}`.audit_log LIMIT 1", "gw_writer", "Cross-DB read security.audit_log"))
        # TRUNCATE requires DROP privilege in MySQL/TiDB. Inspect effective grants
        # instead of running TRUNCATE/DROP against real application tables.
        checks.append(_check_grants_exclude(conn, "gw_writer", ("DROP", "ALTER", "CREATE", "DELETE", "GRANT OPTION")))

    # --- guardian_app checks (1 TLS session) ---
    with db_session(role="guardian_app", database=sec_db) as conn:
        checks.append(_check_allowed(conn, f"SELECT COUNT(*) FROM `{sec_db}`.policies", "guardian_app", "SELECT policies"))
        checks.append(_check_allowed(conn, f"SELECT COUNT(*) FROM `{sec_db}`.audit_log", "guardian_app", "SELECT audit_log"))
        checks.append(_check_denied(conn, f"UPDATE `{sec_db}`.policies SET is_enabled = is_enabled WHERE policy_id = 'M01'", "guardian_app", "UPDATE protected policy configuration"))
        checks.append(_check_denied(conn, f"UPDATE `{sec_db}`.role_ceilings SET max_rows_per_query = max_rows_per_query WHERE role_name = 'AGENT'", "guardian_app", "UPDATE protected role ceilings"))
        checks.append(_check_denied(conn, f"UPDATE `{sec_db}`.column_catalog SET is_selectable = is_selectable WHERE catalog_id = 1", "guardian_app", "UPDATE protected column catalog"))
        checks.append(_check_denied(conn, f"INSERT INTO `{sec_db}`.policies (policy_id, policy_name, category, rule_action, condition_json, description) VALUES ('X98','x','SECURITY','BLOCK','{{}}','x')", "guardian_app", "INSERT protected policy configuration"))
        checks.append(_check_denied(conn, f"UPDATE `{sec_db}`.audit_log SET outcome = 'TAMPERED' WHERE audit_id = 1", "guardian_app", "UPDATE protected audit_log"))
        checks.append(_check_denied(conn, f"DELETE FROM `{sec_db}`.audit_log WHERE audit_id = 1", "guardian_app", "DELETE protected audit_log"))
        checks.append(_check_denied(conn, f"UPDATE `{sec_db}`.executions SET execution_status = 'DENIED' LIMIT 1", "guardian_app", "UPDATE protected executions"))
        checks.append(_check_denied(conn, f"DELETE FROM `{sec_db}`.executions LIMIT 1", "guardian_app", "DELETE protected executions"))
        checks.append(_check_denied(conn, f"DELETE FROM `{sec_db}`.requests LIMIT 1", "guardian_app", "DELETE requests"))
        checks.append(_check_denied(conn, f"SELECT * FROM `{biz_db}`.payment_cards LIMIT 1", "guardian_app", "Cross-DB read biz.payment_cards"))
        checks.append(_check_grants_exclude(conn, "guardian_app", ("DROP", "ALTER", "CREATE", "DELETE", "GRANT OPTION")))

    # --- guardian_readonly checks (1 TLS session) ---
    with db_session(role="guardian_readonly", database=sec_db) as conn:
        checks.append(_check_allowed(conn, f"SELECT COUNT(*) FROM `{sec_db}`.audit_log", "guardian_readonly", "Read audit_log"))
        checks.append(_check_denied(conn, f"INSERT INTO `{sec_db}`.policies (policy_id, policy_name, category, rule_action, condition_json, description) VALUES ('X99','x','SECURITY','BLOCK','{{}}','x')", "guardian_readonly", "INSERT policies"))
        checks.append(_check_denied(conn, f"DELETE FROM `{sec_db}`.alerts LIMIT 1", "guardian_readonly", "DELETE alerts"))

    ok = all(passed for passed, _ in checks)
    lines = [msg for _, msg in checks]
    lines.append(
        "[WARN] TiDB table-level gw_writer grants do not independently enforce column allowlists. "
        "The backend Secure Gateway must validate every requested column and must be the only component "
        "holding gw_writer credentials; direct database access can bypass that application-layer check."
    )
    return ok, lines


if __name__ == "__main__":
    passed, output = run_check()
    print("\n".join(output))
    sys.exit(0 if passed else 1)
