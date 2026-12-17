"""Verify tables, columns, keys, constraints, indexes, and deterministic seed counts."""

from __future__ import annotations

import sys

from database.config.db import db_session
from database.config.settings import get_settings

EXPECTED_SECURITY_TABLES = {
    "schema_migrations",
    "users",
    "refresh_tokens",
    "agents",
    "role_ceilings",
    "query_templates",
    "column_catalog",
    "policies",
    "missions",
    "requests",
    "pipeline_stages",
    "decisions",
    "ai_advisories",
    "approvals",
    "tickets",
    "executions",
    "alerts",
    "behavior_baselines",
    "audit_log",
    "audit_chain_head",
}

EXPECTED_BIZ_TABLES = {
    "customers",
    "employees",
    "products",
    "orders",
    "order_items",
    "payment_cards",
    "internal_credentials",
}


def run_check() -> tuple[bool, list[str]]:
    settings = get_settings()
    lines: list[str] = []
    ok = True

    with db_session(role="owner") as conn:
        with conn.cursor() as cur:
            # 1. Verify tables in security DB
            cur.execute(
                "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_TYPE = 'BASE TABLE'",
                (settings.security_db,),
            )
            sec_tables = {r["TABLE_NAME"] for r in cur.fetchall()}
            missing_sec = EXPECTED_SECURITY_TABLES - sec_tables
            if not missing_sec:
                lines.append(f"[PASS] All {len(EXPECTED_SECURITY_TABLES)} security tables present")
            else:
                ok = False
                lines.append(f"[FAIL] Missing security tables: {sorted(missing_sec)}")

            # 2. Verify tables in business DB
            cur.execute(
                "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_TYPE = 'BASE TABLE'",
                (settings.biz_db,),
            )
            biz_tables = {r["TABLE_NAME"] for r in cur.fetchall()}
            missing_biz = EXPECTED_BIZ_TABLES - biz_tables
            if not missing_biz:
                lines.append(f"[PASS] All {len(EXPECTED_BIZ_TABLES)} business tables present")
            else:
                ok = False
                lines.append(f"[FAIL] Missing business tables: {sorted(missing_biz)}")

            # 3. Verify foreign keys & indexes exist
            cur.execute(
                "SELECT COUNT(*) AS cnt FROM information_schema.TABLE_CONSTRAINTS "
                "WHERE CONSTRAINT_SCHEMA IN (%s, %s) AND CONSTRAINT_TYPE = 'FOREIGN KEY'",
                (settings.security_db, settings.biz_db),
            )
            fk_count = cur.fetchone()["cnt"]
            if fk_count >= 25:
                lines.append(f"[PASS] Foreign key constraints verified (count={fk_count})")
            else:
                ok = False
                lines.append(f"[FAIL] Expected >= 25 foreign keys, found {fk_count}")

            # 4. Verify generated column in order_items
            cur.execute(
                "SELECT EXTRA FROM information_schema.COLUMNS "
                "WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'order_items' AND COLUMN_NAME = 'line_total'",
                (settings.biz_db,),
            )
            col_info = cur.fetchone()
            if col_info and "GENERATED" in col_info["EXTRA"].upper():
                lines.append("[PASS] Generated column order_items.line_total verified")
            else:
                ok = False
                lines.append(f"[FAIL] Generated column line_total check failed: {col_info}")

            # 5. Verify CHECK constraint enforcement (or document if TiDB disables it)
            conn.rollback()
            cur.execute(f"USE `{settings.biz_db}`")
            try:
                cur.execute(
                    "INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (1, 1, -5, 10.00)"
                )
                conn.rollback()
                ok = False
                lines.append("[FAIL] TiDB allowed negative quantity; CHECK constraint is not enforced in this session")
            except Exception as exc:
                conn.rollback()
                error_code = exc.args[0] if getattr(exc, "args", None) else None
                message = str(exc).lower()
                if error_code in {3819, 4025} or "check constraint" in message:
                    lines.append("[PASS] CHECK constraint rejected negative order_items.quantity")
                else:
                    ok = False
                    lines.append(
                        f"[FAIL] Negative quantity insert failed for a non-CHECK reason "
                        f"(code={error_code}, {type(exc).__name__}: {exc})"
                    )

            # 5b. Every column of every business base table must be catalogued (gateway is deny-by-default)
            cur.execute(
                "SELECT c.TABLE_NAME, c.COLUMN_NAME FROM information_schema.COLUMNS c "
                "JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME "
                "LEFT JOIN `" + settings.security_db + "`.column_catalog cc "
                "  ON cc.database_name = c.TABLE_SCHEMA AND cc.table_name = c.TABLE_NAME AND cc.column_name = c.COLUMN_NAME "
                "WHERE c.TABLE_SCHEMA = %s AND t.TABLE_TYPE = 'BASE TABLE' AND cc.catalog_id IS NULL",
                (settings.biz_db,),
            )
            uncatalogued = [f"{r['TABLE_NAME']}.{r['COLUMN_NAME']}" for r in cur.fetchall()]
            if not uncatalogued:
                lines.append("[PASS] column_catalog covers every column of every business table")
            else:
                ok = False
                lines.append(f"[FAIL] Columns missing from column_catalog: {uncatalogued}")

            # 5c. Restricted / crown-jewel columns must never be selectable or writable
            cur.execute(
                f"SELECT COUNT(*) AS cnt FROM `{settings.security_db}`.column_catalog "
                "WHERE sensitivity_level IN ('RESTRICTED', 'CROWN_JEWEL') AND (is_selectable OR is_writable OR is_filterable)"
            )
            exposed = cur.fetchone()["cnt"]
            if exposed == 0:
                lines.append("[PASS] No RESTRICTED/CROWN_JEWEL column is selectable, writable or filterable")
            else:
                ok = False
                lines.append(f"[FAIL] {exposed} restricted/crown-jewel catalog rows allow access")

            # 6. Verify exact business seed counts
            expected_counts = [
                (settings.biz_db, "customers", 203, "200 normal + 3 honeytokens"),
                (settings.biz_db, "employees", 20, "20 employees"),
                (settings.biz_db, "products", 50, "50 products"),
                (settings.biz_db, "orders", 1000, "1000 orders"),
                (settings.biz_db, "order_items", 3000, "3000 order_items"),
                (settings.biz_db, "payment_cards", 100, "100 synthetic payment_cards"),
                (settings.biz_db, "internal_credentials", 3, "3 fake internal_credentials"),
                (settings.security_db, "users", 5, "5 security users"),
                (settings.security_db, "agents", 3, "3 AI agents"),
                (settings.security_db, "policies", 21, "21 policies (M01-M13, S01-S08)"),
                (settings.security_db, "query_templates", 10, "10 templates (T01-T10)"),
                (settings.security_db, "role_ceilings", 5, "5 role ceilings"),
                (settings.security_db, "column_catalog", 73, "every business column catalogued"),
            ]
            for db_name, tbl, expected, label in expected_counts:
                cur.execute(f"SELECT COUNT(*) AS cnt FROM `{db_name}`.`{tbl}`")
                actual = cur.fetchone()["cnt"]
                if actual == expected:
                    lines.append(f"[PASS] {db_name}.{tbl} count={actual} ({label})")
                else:
                    ok = False
                    lines.append(f"[FAIL] {db_name}.{tbl} expected {expected}, found {actual}")

    return ok, lines


if __name__ == "__main__":
    passed, output = run_check()
    print("\n".join(output))
    sys.exit(0 if passed else 1)
