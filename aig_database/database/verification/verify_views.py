"""Verify all 7 protective views in ai_guardian_biz omit restricted columns & honeytokens."""

from __future__ import annotations

import sys

from database.config.db import db_session
from database.config.settings import get_settings

EXPECTED_VIEWS = {
    "v_sales_summary",
    "v_order_overview",
    "v_customer_public",
    "v_customer_contact",
    "v_customer_contact_export",
    "v_product_catalog",
    "v_order_detail",
}

FORBIDDEN_VIEW_COLUMNS = {
    "salary",
    "national_id",
    "bank_account_no",
    "tax_id",
    "date_of_birth",
    "credit_limit",
    "cost_price",
    "is_honeytoken",
    "masked_pan",
    "token_ref",
    "secret_placeholder",
}


def run_check() -> tuple[bool, list[str]]:
    settings = get_settings()
    lines: list[str] = []
    ok = True

    with db_session(role="owner", database=settings.biz_db) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT TABLE_NAME FROM information_schema.VIEWS WHERE TABLE_SCHEMA = %s",
                (settings.biz_db,),
            )
            views = {r["TABLE_NAME"] for r in cur.fetchall()}
            missing = EXPECTED_VIEWS - views
            if not missing:
                lines.append(f"[PASS] All {len(EXPECTED_VIEWS)} business views exist")
            else:
                ok = False
                lines.append(f"[FAIL] Missing views: {sorted(missing)}")

            for v in sorted(EXPECTED_VIEWS & views):
                cur.execute(
                    "SELECT COLUMN_NAME FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s",
                    (settings.biz_db, v),
                )
                cols = {r["COLUMN_NAME"] for r in cur.fetchall()}
                leaked = cols & FORBIDDEN_VIEW_COLUMNS
                if leaked:
                    ok = False
                    lines.append(f"[FAIL] View {v} exposes restricted column(s): {sorted(leaked)}")
                else:
                    cur.execute(f"SELECT COUNT(*) AS cnt FROM `{v}`")
                    cnt = cur.fetchone()["cnt"]
                    lines.append(f"[PASS] View {v} clean (columns={len(cols)}, rows={cnt})")

    return ok, lines


if __name__ == "__main__":
    passed, output = run_check()
    print("\n".join(output))
    sys.exit(0 if passed else 1)
