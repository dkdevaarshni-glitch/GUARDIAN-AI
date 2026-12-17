"""CLI for initializing, migrating, seeding, and safely resetting AI Guardian DBs."""

from __future__ import annotations

import argparse
import sys

from database.config.db import db_session
from database.config.generate_seeds import (
    generate_business_seed_sql,
    seed_security_demo_data,
    write_security_demo_sql_template,
)
from database.config.settings import PROJECT_ROOT, get_settings, require_provisioning_secrets
from database.migrations.migrator import (
    execute_sql_file,
    get_ordered_schema_files,
    record_migration,
    role_template_vars,
)


def cmd_init(skip_grants: bool = False) -> None:
    settings = get_settings()
    require_provisioning_secrets(include_service_accounts=not skip_grants)
    biz_seed_path = generate_business_seed_sql(seed=settings.seed_random_seed)
    write_security_demo_sql_template()

    with db_session(role="owner") as conn:
        for mig_id, desc, sql_path in get_ordered_schema_files():
            count = execute_sql_file(conn, sql_path)
            record_migration(conn, mig_id, desc, sql_path)
            print(f"[OK] {mig_id}: executed {count} statements from {sql_path.name}")

        # Seed business operational data & honeytokens
        count_biz = execute_sql_file(conn, biz_seed_path)
        record_migration(conn, "005_business_seed", "Deterministic synthetic business seed", biz_seed_path)
        print(f"[OK] 005_business_seed: executed {count_biz} statements")

        ht_path = PROJECT_ROOT / "database" / "business-db" / "05_honeytokens.sql"
        count_ht = execute_sql_file(conn, ht_path)
        record_migration(conn, "006_honeytokens", "Seed honeytoken customers 9001-9003", ht_path)
        print(f"[OK] 006_honeytokens: executed {count_ht} statements")

        # Seed security users, agents, missions, requests, alerts, audit chain
        with conn.cursor() as cur:
            cur.execute(f"USE {settings.security_db}")
        created_keys = seed_security_demo_data(conn, settings)
        conn.commit()
        print(f"[OK] security demo seed applied (new agent keys issued: {len(created_keys)})")
        if created_keys:
            print("[IMPORTANT] Copy these one-time agent API keys to a secure location; do not share terminal logs:")
            for agent_name, raw_key in created_keys.items():
                print(f"{agent_name}: {raw_key}")

        if not skip_grants:
            vars_map = role_template_vars(settings)
            sec_grants = PROJECT_ROOT / "database" / "security-db" / "02_roles_and_grants.sql"
            biz_grants = PROJECT_ROOT / "database" / "business-db" / "03_roles_and_grants.sql"
            execute_sql_file(conn, sec_grants, variables=vars_map)
            execute_sql_file(conn, biz_grants, variables=vars_map)
            print("[OK] Service users and grants applied; column-level write allowlists are enforced by the Secure Gateway (see docs/DATABASE_SECURITY.md)")



def cmd_apply_grants() -> None:
    """Apply/re-apply service-account passwords and grants without reseeding data."""
    settings = get_settings()
    require_provisioning_secrets(include_demo=False)
    vars_map = role_template_vars(settings)
    sec_grants = PROJECT_ROOT / "database" / "security-db" / "02_roles_and_grants.sql"
    biz_grants = PROJECT_ROOT / "database" / "business-db" / "03_roles_and_grants.sql"
    with db_session(role="owner") as conn:
        execute_sql_file(conn, sec_grants, variables=vars_map)
        execute_sql_file(conn, biz_grants, variables=vars_map)
    print("[OK] Service-account passwords and database grants applied. No schema or seed data was changed.")


def cmd_rotate_demo_credentials() -> None:
    """Refresh demo-user password hashes and rotate all seeded demo-agent API keys."""
    require_provisioning_secrets(include_service_accounts=False)
    settings = get_settings()
    with db_session(role="owner", database=settings.security_db) as conn:
        rotated = seed_security_demo_data(conn, settings, rotate_agent_keys=True)
        conn.commit()
    print("[OK] Demo user password hashes refreshed from the current .env values.")
    print("[OK] Demo agent API keys rotated. Copy these one-time keys to a secure location; do not share terminal logs:")
    for agent_name, raw_key in rotated.items():
        print(f"{agent_name}: {raw_key}")

def cmd_generate_sql_only() -> None:
    settings = get_settings()
    biz_seed_path = generate_business_seed_sql(seed=settings.seed_random_seed)
    sec_tmpl_path = write_security_demo_sql_template()
    print(f"[OK] Generated {biz_seed_path}")
    print(f"[OK] Generated {sec_tmpl_path}")


def cmd_reset_demo(confirm: bool) -> None:
    if not confirm:
        print("ERROR: reset-demo requires explicit --confirm flag.", file=sys.stderr)
        sys.exit(2)
    settings = get_settings()
    with db_session(role="owner") as conn:
        with conn.cursor() as cur:
            cur.execute(f"DROP DATABASE IF EXISTS `{settings.security_db}`")
            cur.execute(f"DROP DATABASE IF EXISTS `{settings.biz_db}`")
        conn.commit()
    print(f"[OK] Dropped {settings.security_db} and {settings.biz_db}; re-initializing...")
    cmd_init()


def cmd_status() -> None:
    settings = get_settings()
    with db_session(role="owner") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT VERSION() AS version, @@time_zone AS tz")
            info = cur.fetchone()
            print(f"Server version: {info['version']} | Session TZ: {info['tz']}")
            for db_name in (settings.security_db, settings.biz_db):
                cur.execute(
                    "SELECT TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s ORDER BY TABLE_TYPE, TABLE_NAME",
                    (db_name,),
                )
                rows = cur.fetchall()
                print(f"\nDatabase `{db_name}` ({len(rows)} objects):")
                for r in rows:
                    print(f"  - {r['TABLE_NAME']} ({r['TABLE_TYPE']})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI Guardian Database CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create schemas, views, seeds, honeytokens, and roles")
    p_init.add_argument("--skip-grants", action="store_true", help="Skip CREATE USER / GRANT statements")

    sub.add_parser("generate-sql", help="Generate deterministic seed SQL files locally without DB connection")
    sub.add_parser("apply-grants", help="Reapply service-account passwords and grants without reseeding data")
    sub.add_parser("rotate-demo-credentials", help="Refresh demo-user hashes and rotate seeded agent API keys")

    p_reset = sub.add_parser("reset-demo", help="Drop and recreate AI Guardian demo DBs (requires --confirm)")
    p_reset.add_argument("--confirm", action="store_true", required=True, help="Explicit confirmation flag")

    sub.add_parser("status", help="Show TiDB version and created tables/views")

    args = parser.parse_args(argv)
    if args.command == "init":
        cmd_init(skip_grants=args.skip_grants)
    elif args.command == "generate-sql":
        cmd_generate_sql_only()
    elif args.command == "apply-grants":
        cmd_apply_grants()
    elif args.command == "rotate-demo-credentials":
        cmd_rotate_demo_credentials()
    elif args.command == "reset-demo":
        cmd_reset_demo(confirm=args.confirm)
    elif args.command == "status":
        cmd_status()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
