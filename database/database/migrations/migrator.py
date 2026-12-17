"""Idempotent SQL runner and schema migration tracker for TiDB Cloud."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from database.config.security_utils import sha256_hex
from database.config.settings import PROJECT_ROOT, TiDBSettings, get_settings

_PLACEHOLDER_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")


def split_sql_statements(sql_text: str) -> list[str]:
    """Split SQL text into executable statements while stripping comment-only blocks."""
    statements: list[str] = []
    current: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(sql_text)

    while i < n:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < n else ""

        # Line comment -- ...
        if not in_single and not in_double and ch == "-" and nxt == "-":
            while i < n and sql_text[i] != "\n":
                i += 1
            continue

        # Block comment /* ... */
        if not in_single and not in_double and ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (sql_text[i] == "*" and sql_text[i + 1] == "/"):
                i += 1
            i += 2
            continue

        if ch == "'" and not in_double:
            # Handle escaped quote '' or \'
            if in_single and nxt == "'":
                current.append("''")
                i += 2
                continue
            if not (i > 0 and sql_text[i - 1] == "\\"):
                in_single = not in_single
        elif ch == '"' and not in_single:
            if not (i > 0 and sql_text[i - 1] == "\\"):
                in_double = not in_double

        if ch == ";" and not in_single and not in_double:
            stmt = "".join(current).strip()
            if stmt:
                statements.append(stmt)
            current = []
        else:
            current.append(ch)
        i += 1

    tail = "".join(current).strip()
    if tail:
        statements.append(tail)
    return statements


def render_sql_template(sql_text: str, variables: dict[str, str]) -> str:
    """Substitute ${VAR} placeholders safely without printing secrets."""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in variables or not variables[key]:
            raise RuntimeError(f"Missing required SQL substitution variable: {key}")
        # Escape single quotes for SQL string literals
        return variables[key].replace("\\", "\\\\").replace("'", "''")

    return _PLACEHOLDER_RE.sub(_replace, sql_text)


def execute_sql_file(
    conn,
    sql_path: Path,
    variables: dict[str, str] | None = None,
    ignore_errors: Iterable[int] = (),
) -> int:
    """Execute all statements in a SQL file inside the given PyMySQL connection."""
    raw = sql_path.read_text(encoding="utf-8")
    rendered = render_sql_template(raw, variables) if variables is not None else raw
    statements = split_sql_statements(rendered)
    ignored = set(ignore_errors)
    executed = 0

    with conn.cursor() as cur:
        for stmt in statements:
            try:
                cur.execute(stmt)
                executed += 1
            except Exception as exc:
                err_code = exc.args[0] if getattr(exc, "args", None) else None
                if err_code in ignored:
                    continue
                raise RuntimeError(f"Failed executing {sql_path.name}: {exc}") from exc
    conn.commit()
    return executed


def record_migration(conn, migration_id: str, description: str, sql_path: Path) -> None:
    checksum = sha256_hex(sql_path.read_bytes())
    with conn.cursor() as cur:
        cur.execute(f"USE `{get_settings().security_db}`")
        cur.execute(
            """
            INSERT INTO schema_migrations (migration_id, description, checksum_sha256)
            VALUES (%s, %s, %s)
            ON DUPLICATE KEY UPDATE checksum_sha256 = VALUES(checksum_sha256)
            """,
            (migration_id, description, checksum),
        )
    conn.commit()


def role_template_vars(settings: TiDBSettings) -> dict[str, str]:
    return {
        "TIDB_GUARDIAN_APP_USER": settings.guardian_app_user,
        "TIDB_GUARDIAN_APP_PASSWORD": settings.guardian_app_password,
        "TIDB_GUARDIAN_READONLY_USER": settings.guardian_readonly_user,
        "TIDB_GUARDIAN_READONLY_PASSWORD": settings.guardian_readonly_password,
        "TIDB_GW_READER_USER": settings.gw_reader_user,
        "TIDB_GW_READER_PASSWORD": settings.gw_reader_password,
        "TIDB_GW_WRITER_USER": settings.gw_writer_user,
        "TIDB_GW_WRITER_PASSWORD": settings.gw_writer_password,
    }


def get_ordered_schema_files() -> list[tuple[str, str, Path]]:
    db_dir = PROJECT_ROOT / "database"
    return [
        ("001_security_schema", "Create Security State Database schema", db_dir / "security-db" / "01_schema.sql"),
        ("002_business_schema", "Create Company Business Database schema", db_dir / "business-db" / "01_schema.sql"),
        ("003_business_views", "Create 7 protective Company Business views", db_dir / "business-db" / "02_views.sql"),
        ("004_security_policies_catalog", "Seed role ceilings, templates, catalog, policies", db_dir / "security-db" / "03_seed_policies_catalog.sql"),
    ]
