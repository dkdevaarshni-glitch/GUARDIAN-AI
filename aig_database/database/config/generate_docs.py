"""Generate docs/DATA_DICTIONARY.md directly from the SQL schema files (no database needed).

The dictionary is derived from the same files that create the databases, so it cannot drift from
the real schema. Business-table columns also show their sensitivity classification from the
seeded ``column_catalog``. Run:  python -m database.config.generate_docs
"""

from __future__ import annotations

import re
from pathlib import Path

from database.config.settings import PROJECT_ROOT

SECURITY_SCHEMA = PROJECT_ROOT / "database" / "security-db" / "01_schema.sql"
BUSINESS_SCHEMA = PROJECT_ROOT / "database" / "business-db" / "01_schema.sql"
CATALOG_SEED = PROJECT_ROOT / "database" / "security-db" / "03_seed_policies_catalog.sql"
OUTPUT = PROJECT_ROOT / "docs" / "DATA_DICTIONARY.md"

_TYPE_STOP = re.compile(r"\s+(NOT NULL|NULL|DEFAULT|AUTO_INCREMENT|GENERATED|ON UPDATE|COMMENT)\b", re.I)


def _split_top_level(body: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    quote = False
    cur: list[str] = []
    for ch in body:
        if ch == "'":
            quote = not quote
        if not quote:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def _strip_comments(body: str) -> str:
    return "\n".join(line for line in body.splitlines() if not line.strip().startswith("--"))


def parse_schema(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    tables = []
    purposes = {}
    for m in re.finditer(r"--\s*\d+\.\s+(\w+)\s+\((.*?)\)\s*$", text, re.M):
        purposes[m.group(1)] = m.group(2).strip()
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\n\) ENGINE", text, re.S):
        name, body = m.group(1), _strip_comments(m.group(2))
        table = {"name": name, "purpose": purposes.get(name, ""), "columns": [], "pk": [], "unique": [],
                 "fks": {}, "checks": [], "indexes": []}
        for item in _split_top_level(body):
            flat = " ".join(item.split())
            upper = flat.upper()
            if upper.startswith("PRIMARY KEY"):
                table["pk"] = [c.strip() for c in re.search(r"\((.*?)\)", flat).group(1).split(",")]
            elif upper.startswith("UNIQUE KEY"):
                mm = re.match(r"UNIQUE KEY (\w+) \((.*?)\)", flat)
                table["unique"].append(([c.strip() for c in mm.group(2).split(",")], mm.group(1)))
            elif upper.startswith("KEY "):
                mm = re.match(r"KEY (\w+) \((.*?)\)", flat)
                table["indexes"].append((mm.group(1), mm.group(2)))
            elif upper.startswith("CONSTRAINT"):
                if " FOREIGN KEY" in upper:
                    mm = re.search(r"FOREIGN KEY \((\w+)\) REFERENCES (\w+) \((\w+)\)(?: ON DELETE ([A-Z ]+))?", flat)
                    action = f" (ON DELETE {mm.group(4).strip()})" if mm.group(4) else ""
                    table["fks"][mm.group(1)] = f"FK -> {mm.group(2)}.{mm.group(3)}{action}"
                elif " CHECK " in upper:
                    mm = re.match(r"CONSTRAINT (\w+) CHECK \((.*)\)$", flat)
                    table["checks"].append((mm.group(1), mm.group(2)))
            else:
                name_col, rest = flat.split(" ", 1)
                tm = _TYPE_STOP.search(" " + rest)
                col_type = (rest[: tm.start() - 1] if tm else rest).strip()
                dm = re.search(r"DEFAULT (.+?)(?: ON UPDATE .*)?$", rest, re.I)
                default = dm.group(1).strip() if dm else ""
                if "GENERATED ALWAYS" in rest.upper():
                    default = "generated: " + re.search(r"AS \((.*)\) STORED", rest, re.I).group(1)
                table["columns"].append({
                    "name": name_col, "type": col_type,
                    "null": "NO" if "NOT NULL" in rest.upper() or name_col in table["pk"] else "YES",
                    "default": default, "auto": "AUTO_INCREMENT" in rest.upper(),
                })
        tables.append(table)
    return tables


def parse_catalog() -> dict[tuple[str, str], str]:
    seed = CATALOG_SEED.read_text(encoding="utf-8")
    return {(t, c): s for t, c, s in re.findall(r"\('ai_guardian_biz', '(\w+)', '(\w+)', '[^']*', '(\w+)'", seed)}


def _key_text(table: dict, col: str) -> str:
    keys = []
    if col in table["pk"]:
        keys.append("PK" + (" (auto)" if next(c for c in table["columns"] if c["name"] == col)["auto"] else ""))
    for cols, _ in table["unique"]:
        if cols == [col]:
            keys.append("UNIQUE")
        elif col in cols:
            keys.append("UNIQUE(" + ", ".join(cols) + ")")
    if col in table["fks"]:
        keys.append(table["fks"][col])
    return "; ".join(keys)


def render_table(table: dict, catalog: dict | None) -> list[str]:
    out = [f"### `{table['name']}`", ""]
    if table["purpose"]:
        out += [table["purpose"][0].upper() + table["purpose"][1:] + ".", ""]
    header = "| Column | Type | Null | Default | Key / Constraint |" + (" Sensitivity |" if catalog else "")
    sep = "|---|---|---|---|---|" + ("---|" if catalog else "")
    out += [header, sep]
    for c in table["columns"]:
        row = f"| `{c['name']}` | `{c['type']}` | {c['null']} | {('`' + c['default'] + '`') if c['default'] else ''} | {_key_text(table, c['name'])} |"
        if catalog:
            row += f" {catalog.get((table['name'], c['name']), '?')} |"
        out.append(row)
    if table["checks"]:
        out += ["", "Check constraints: " + "; ".join(f"`{n}`: `{e}`" for n, e in table["checks"])]
    if table["indexes"]:
        out += ["", "Secondary indexes: " + ", ".join(f"`{n}` ({cols})" for n, cols in table["indexes"])]
    return out + [""]


def build_document() -> str:
    sec = parse_schema(SECURITY_SCHEMA)
    biz = parse_schema(BUSINESS_SCHEMA)
    catalog = parse_catalog()
    lines = [
        "# AI Guardian Data Dictionary",
        "",
        "> Generated by `python -m database.config.generate_docs` from the SQL schema files. Do not edit by hand;",
        "> a unit test fails if this file differs from the schema.",
        "",
        f"All timestamps are UTC `DATETIME(6)`. UUIDs are `CHAR(36)`. Structured data uses native `JSON`. "
        f"{len(sec)} security tables and {len(biz)} business tables, "
        f"{sum(len(t['columns']) for t in sec + biz)} columns in total.",
        "",
        "## 1. Security State Database (`ai_guardian_security`)",
        "",
    ]
    for t in sec:
        lines += render_table(t, None)
    lines += ["## 2. Company Business Database (`ai_guardian_biz`)", "",
              "The *Sensitivity* column is the classification seeded into `column_catalog`. "
              "`RESTRICTED` and `CROWN_JEWEL` columns are never selectable, writable or filterable through the gateway.", ""]
    for t in biz:
        lines += render_table(t, catalog)
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    OUTPUT.write_text(build_document(), encoding="utf-8")
    print(f"[OK] Wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
