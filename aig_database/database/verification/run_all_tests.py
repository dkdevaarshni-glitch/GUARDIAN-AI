"""Run the full AI Guardian database verification suite."""

from __future__ import annotations

import sys

from database.verification import (
    verify_connection,
    verify_honeytokens,
    verify_permissions,
    verify_schema,
    verify_scenarios,
    verify_views,
)


def main() -> int:
    suites = [
        ("1. Connection & Databases", verify_connection.run_check),
        ("2. Schema, Constraints & Seeds", verify_schema.run_check),
        ("3. Protective Views", verify_views.run_check),
        ("4. Honeytokens", verify_honeytokens.run_check),
        ("5. Role Permissions & Denials", verify_permissions.run_check),
        ("6. Demo Scenarios & Audit Chain", verify_scenarios.run_check),
    ]

    overall_ok = True
    for title, fn in suites:
        print(f"\n=== {title} ===")
        try:
            ok, lines = fn()
            for line in lines:
                print(line)
            if not ok:
                overall_ok = False
        except Exception as exc:
            overall_ok = False
            print(f"[FAIL] Suite crashed: {type(exc).__name__}: {exc}")

    print("\n==========================================")
    print(f"OVERALL VERIFICATION: {'PASS' if overall_ok else 'FAIL'}")
    print("==========================================")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
