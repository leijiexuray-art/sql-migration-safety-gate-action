#!/usr/bin/env python3
"""Standalone GitHub Action entrypoint for SQL Migration Safety Gate.

Zero external dependencies (Python 3.11+ stdlib only).
Mirrors the deterministic PostgreSQL lock-risk rules from pricegate.sqlgate.
"""

from __future__ import annotations

import glob
import os
import re
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

_LOCK_RANK: dict[str, int] = {
    "NONE": 0,
    "ROW EXCLUSIVE": 1,
    "SHARE": 2,
    "ACCESS EXCLUSIVE": 3,
}

_SEVERITY_RANK: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
    "NONE": 99,
}

_DOLLAR_TAG_RE = re.compile(r"\$[A-Za-z_0-9]*\$")

_SET_LOCK_TIMEOUT_RE = re.compile(
    r"\bSET\s+(?:LOCAL\s+)?lock_timeout\s*(?:=|TO)\s*'?([1-9]\d*(?:\s*[a-zA-Z]+)?)'?",
    re.IGNORECASE,
)

_DDL_RE = re.compile(
    r"\b(?:ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+(?:TABLE|INDEX)|TRUNCATE)\b",
    re.IGNORECASE,
)

_CREATE_INDEX_NO_CONCURRENTLY_RE = re.compile(
    r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b(?!\s+CONCURRENTLY\b)",
    re.IGNORECASE,
)

_DROP_INDEX_NO_CONCURRENTLY_RE = re.compile(
    r"\bDROP\s+INDEX\b(?!\s+CONCURRENTLY\b)",
    re.IGNORECASE,
)

_ALTER_COLUMN_TYPE_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([\w\".]+).*?"
    r"\bALTER\s+(?:COLUMN\s+)?([\w\"]+)\s+(?:SET\s+DATA\s+)?TYPE\s+([^\s,;]+)",
    re.IGNORECASE | re.DOTALL,
)

_ALTER_TABLE_NAME_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([\w\".]+)",
    re.IGNORECASE,
)

_ADD_COLUMN_CLAUSE_RE = re.compile(
    r"\bADD\s+(?:COLUMN\s+|(?!CONSTRAINT\b|PRIMARY\b|UNIQUE\b|FOREIGN\b|CHECK\b|EXCLUDE\b))"
    r"(?:IF\s+NOT\s+EXISTS\s+)?([\w\"]+)\s+([^,;]+)",
    re.IGNORECASE,
)

_SET_NOT_NULL_RE = re.compile(
    r"\bALTER\s+(?:COLUMN\s+)?([\w\"]+)\s+SET\s+NOT\s+NULL\b",
    re.IGNORECASE,
)

_CHECK_NOT_NULL_NOT_VALID_RE = re.compile(
    r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([\w\".]+).*?"
    r"\bADD\s+CONSTRAINT\b.*?\bCHECK\s*\(\s*([\w\"]+)\s+IS\s+NOT\s+NULL\s*\).*?\bNOT\s+VALID\b",
    re.IGNORECASE | re.DOTALL,
)

_DROP_TABLE_OR_TRUNCATE_RE = re.compile(
    r"\b(?:DROP\s+TABLE|TRUNCATE(?:\s+TABLE)?)\b",
    re.IGNORECASE,
)

_ALTER_DROP_COLUMN_RE = re.compile(
    r"\bALTER\s+TABLE\b.*?\bDROP\s+(?:COLUMN\s+|(?!CONSTRAINT\b|DEFAULT\b|NOT\s+NULL\b|EXPRESSION\b|IDENTITY\b|STATISTICS\b))",
    re.IGNORECASE | re.DOTALL,
)

_UNBOUNDED_DML_START_RE = re.compile(
    r"^\s*(UPDATE\s+[\w\".]+|DELETE\s+FROM\s+[\w\".]+)\b",
    re.IGNORECASE,
)


@dataclass
class SQLFinding:
    file_path: str
    line: int
    rule_id: str
    severity: str
    lock_level: str
    statement_index: int
    message: str
    safe_rewrite: str


def split_sql_statements_with_lines(sql_text: str) -> list[tuple[str, int]]:
    statements: list[tuple[str, int]] = []
    buf: list[str] = []
    stmt_start_line: int | None = None
    line = 1
    n = len(sql_text)
    i = 0

    while i < n:
        ch = sql_text[i]
        nxt = sql_text[i + 1] if i + 1 < n else ""

        if ch == "-" and nxt == "-":
            i += 2
            while i < n and sql_text[i] != "\n":
                i += 1
            buf.append(" ")
            continue

        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql_text[i] == "/" and i + 1 < n and sql_text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql_text[i] == "*" and i + 1 < n and sql_text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if sql_text[i] == "\n":
                        line += 1
                    i += 1
            buf.append(" ")
            continue

        if ch == "'":
            if stmt_start_line is None:
                stmt_start_line = line
            buf.append(ch)
            i += 1
            while i < n:
                c = sql_text[i]
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
                if c == "'":
                    if i < n and sql_text[i] == "'":
                        buf.append("'")
                        i += 1
                    else:
                        break
            continue

        if ch == '"':
            if stmt_start_line is None:
                stmt_start_line = line
            buf.append(ch)
            i += 1
            while i < n:
                c = sql_text[i]
                if c == "\n":
                    line += 1
                buf.append(c)
                i += 1
                if c == '"':
                    if i < n and sql_text[i] == '"':
                        buf.append('"')
                        i += 1
                    else:
                        break
            continue

        if ch == "$":
            m = _DOLLAR_TAG_RE.match(sql_text, i)
            if m:
                if stmt_start_line is None:
                    stmt_start_line = line
                tag = m.group(0)
                end = sql_text.find(tag, m.end())
                if end == -1:
                    chunk = sql_text[i:]
                    line += chunk.count("\n")
                    buf.append(chunk)
                    i = n
                else:
                    chunk = sql_text[i : end + len(tag)]
                    line += chunk.count("\n")
                    buf.append(chunk)
                    i = end + len(tag)
                continue

        if ch == ";":
            stmt = "".join(buf).strip()
            if stmt:
                statements.append((stmt, stmt_start_line or line))
            buf = []
            stmt_start_line = None
            i += 1
            continue

        if not ch.isspace() and stmt_start_line is None:
            stmt_start_line = line
        if ch == "\n":
            line += 1
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        statements.append((tail, stmt_start_line or line))

    return statements


def _normalize_ident(raw: str) -> str:
    return raw.strip().strip('"').lower()


def audit_sql_file(sql_text: str, file_path: str) -> tuple[int, list[SQLFinding]]:
    statements = split_sql_statements_with_lines(sql_text or "")
    if not statements:
        return 0, []

    findings: list[SQLFinding] = []
    lock_timeout_set = False
    ddl_without_lock_timeout: tuple[int, int, str] | None = None
    validated_not_null_cols: set[tuple[str, str]] = set()

    for idx, (stmt, stmt_line) in enumerate(statements):
        if _SET_LOCK_TIMEOUT_RE.search(stmt):
            lock_timeout_set = True

        chk = _CHECK_NOT_NULL_NOT_VALID_RE.search(stmt)
        if chk:
            validated_not_null_cols.add(
                (_normalize_ident(chk.group(1)), _normalize_ident(chk.group(2)))
            )

        if _DDL_RE.search(stmt) and not lock_timeout_set and ddl_without_lock_timeout is None:
            ddl_without_lock_timeout = (idx, stmt_line, stmt)

        if _CREATE_INDEX_NO_CONCURRENTLY_RE.search(stmt):
            rewrite = re.sub(
                r"\b(CREATE\s+(?:UNIQUE\s+)?INDEX)\b",
                r"\1 CONCURRENTLY",
                stmt,
                count=1,
                flags=re.IGNORECASE,
            )
            findings.append(
                SQLFinding(
                    file_path=file_path,
                    line=stmt_line,
                    rule_id="PG-INDEX-NO-CONCURRENTLY",
                    severity="critical",
                    lock_level="SHARE",
                    statement_index=idx,
                    message=(
                        "CREATE INDEX without CONCURRENTLY acquires a SHARE lock "
                        "and blocks all writes (INSERT/UPDATE/DELETE) on the table."
                    ),
                    safe_rewrite=f"{rewrite};",
                )
            )

        if _DROP_INDEX_NO_CONCURRENTLY_RE.search(stmt):
            rewrite = re.sub(
                r"\b(DROP\s+INDEX)\b",
                r"\1 CONCURRENTLY",
                stmt,
                count=1,
                flags=re.IGNORECASE,
            )
            findings.append(
                SQLFinding(
                    file_path=file_path,
                    line=stmt_line,
                    rule_id="PG-DROP-INDEX-NO-CONCURRENTLY",
                    severity="high",
                    lock_level="ACCESS EXCLUSIVE",
                    statement_index=idx,
                    message=(
                        "DROP INDEX without CONCURRENTLY acquires an ACCESS EXCLUSIVE lock "
                        "and blocks all reads and writes on the table."
                    ),
                    safe_rewrite=f"{rewrite};",
                )
            )

        alter_type_match = _ALTER_COLUMN_TYPE_RE.search(stmt)
        if alter_type_match:
            table_name = alter_type_match.group(1)
            col_name = alter_type_match.group(2)
            new_type = alter_type_match.group(3)
            findings.append(
                SQLFinding(
                    file_path=file_path,
                    line=stmt_line,
                    rule_id="PG-ALTER-COLUMN-TYPE",
                    severity="critical",
                    lock_level="ACCESS EXCLUSIVE",
                    statement_index=idx,
                    message=(
                        f"ALTER TABLE {table_name} ALTER COLUMN {col_name} TYPE {new_type} "
                        "triggers a full table rewrite under an ACCESS EXCLUSIVE lock."
                    ),
                    safe_rewrite=(
                        f"ALTER TABLE {table_name} ADD COLUMN {col_name}_new {new_type};\n"
                        f"-- Backfill {col_name}_new in small batches, then swap columns inside a short lock_timeout."
                    ),
                )
            )

        table_match = _ALTER_TABLE_NAME_RE.search(stmt)
        if table_match:
            table_name = table_match.group(1)
            norm_table = _normalize_ident(table_name)

            for add_match in _ADD_COLUMN_CLAUSE_RE.finditer(stmt):
                col_name = add_match.group(1)
                col_def = add_match.group(2)
                if re.search(r"\bNOT\s+NULL\b", col_def, re.IGNORECASE) and not re.search(
                    r"\bDEFAULT\b", col_def, re.IGNORECASE
                ):
                    findings.append(
                        SQLFinding(
                            file_path=file_path,
                            line=stmt_line,
                            rule_id="PG-ADD-NOT-NULL-NO-DEFAULT",
                            severity="high",
                            lock_level="ACCESS EXCLUSIVE",
                            statement_index=idx,
                            message=(
                                f"Adding NOT NULL column {col_name} on {table_name} without a DEFAULT "
                                "fails on non-empty tables and requires an ACCESS EXCLUSIVE lock."
                            ),
                            safe_rewrite=(
                                f"ALTER TABLE {table_name} ADD COLUMN {col_name} "
                                f"{re.sub(r'\\s*\\bNOT\\s+NULL\\b', '', col_def, flags=re.IGNORECASE).strip()} "
                                "NOT NULL DEFAULT <safe_default>;"
                            ),
                        )
                    )

            for snn_match in _SET_NOT_NULL_RE.finditer(stmt):
                col_name = snn_match.group(1)
                if (norm_table, _normalize_ident(col_name)) not in validated_not_null_cols:
                    constraint_name = f"{norm_table.split('.')[-1]}_{_normalize_ident(col_name)}_not_null"
                    findings.append(
                        SQLFinding(
                            file_path=file_path,
                            line=stmt_line,
                            rule_id="PG-ADD-NOT-NULL-NO-DEFAULT",
                            severity="high",
                            lock_level="ACCESS EXCLUSIVE",
                            statement_index=idx,
                            message=(
                                f"SET NOT NULL on {table_name}.{col_name} scans the entire table under "
                                "an ACCESS EXCLUSIVE lock unless backed by a validated NOT VALID check constraint."
                            ),
                            safe_rewrite=(
                                f"ALTER TABLE {table_name} ADD CONSTRAINT {constraint_name} "
                                f"CHECK ({col_name} IS NOT NULL) NOT VALID;\n"
                                f"ALTER TABLE {table_name} VALIDATE CONSTRAINT {constraint_name};\n"
                                f"ALTER TABLE {table_name} ALTER COLUMN {col_name} SET NOT NULL;"
                            ),
                        )
                    )

        if _DROP_TABLE_OR_TRUNCATE_RE.search(stmt) or _ALTER_DROP_COLUMN_RE.search(stmt):
            findings.append(
                SQLFinding(
                    file_path=file_path,
                    line=stmt_line,
                    rule_id="PG-DESTRUCTIVE-DROP",
                    severity="critical",
                    lock_level="ACCESS EXCLUSIVE",
                    statement_index=idx,
                    message=(
                        "Destructive DDL (DROP TABLE / TRUNCATE / DROP COLUMN) acquires an "
                        "ACCESS EXCLUSIVE lock and irreversibly removes data or schema."
                    ),
                    safe_rewrite=(
                        "-- Decouple application reads/writes first, archive or rename the object, "
                        "and execute the final drop in a separate post-deploy migration with:\n"
                        "SET lock_timeout = '2s';"
                    ),
                )
            )

        dml_match = _UNBOUNDED_DML_START_RE.search(stmt)
        if dml_match and not re.search(r"\bWHERE\b", stmt, re.IGNORECASE):
            dml_head = dml_match.group(1)
            findings.append(
                SQLFinding(
                    file_path=file_path,
                    line=stmt_line,
                    rule_id="PG-UNBOUNDED-DML",
                    severity="high",
                    lock_level="ROW EXCLUSIVE",
                    statement_index=idx,
                    message=(
                        f"Unbounded {dml_head.split()[0].upper()} without a WHERE clause locks "
                        "every row in the table and causes severe bloat and replication lag."
                    ),
                    safe_rewrite=(
                        f"{stmt} WHERE id BETWEEN $1 AND $2; "
                        "-- Execute in bounded primary-key batches."
                    ),
                )
            )

    if ddl_without_lock_timeout is not None:
        idx, stmt_line, stmt = ddl_without_lock_timeout
        findings.append(
            SQLFinding(
                file_path=file_path,
                line=stmt_line,
                rule_id="PG-NO-LOCK-TIMEOUT",
                severity="medium",
                lock_level="NONE",
                statement_index=idx,
                message=(
                    "DDL statement runs without a preceding SET lock_timeout, risking "
                    "indefinite lock-queue pileups blocking production traffic."
                ),
                safe_rewrite=f"SET lock_timeout = '2s';\n{stmt};",
            )
        )

    return len(statements), findings


def _escape_gh_cmd(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _write_github_output(outputs: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        for key, value in outputs.items():
            if "\n" in value or "\r" in value:
                delim = f"EOF_{uuid.uuid4().hex}"
                fh.write(f"{key}<<{delim}\n{value}\n{delim}\n")
            else:
                fh.write(f"{key}={value}\n")


def _write_step_summary(markdown: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write(markdown + "\n")


def _resolve_sql_files(raw_paths: str) -> list[str]:
    patterns = [p.strip() for p in re.split(r"[\n,]+", raw_paths) if p.strip()]
    matched: list[str] = []
    seen: set[str] = set()
    for pat in patterns:
        expanded = sorted(glob.glob(pat, recursive=True))
        if not expanded and os.path.isfile(pat):
            expanded = [pat]
        for path in expanded:
            if os.path.isfile(path) and path not in seen:
                seen.add(path)
                matched.append(path)
    return matched


def _max_lock(findings: list[SQLFinding]) -> str:
    best = "NONE"
    best_rank = 0
    for f in findings:
        rank = _LOCK_RANK.get(f.lock_level, 0)
        if rank > best_rank:
            best = f.lock_level
            best_rank = rank
    return best


def _build_markdown_report(
    files_scanned: int,
    statements_total: int,
    findings: list[SQLFinding],
    verdict: str,
    fail_on: str,
) -> str:
    icon = {"PASS": "✅", "WARN": "⚠️", "BLOCK": "🛑"}.get(verdict, "ℹ️")
    critical_count = sum(1 for f in findings if f.severity == "critical")
    high_count = sum(1 for f in findings if f.severity == "high")
    medium_count = sum(1 for f in findings if f.severity == "medium")

    lines = [
        f"## {icon} SQL Migration Safety Gate — `{verdict}`",
        "",
        f"- **Files scanned**: `{files_scanned}`",
        f"- **Statements analyzed**: `{statements_total}`",
        f"- **Max lock level**: `{_max_lock(findings)}`",
        f"- **Findings**: `{critical_count}` critical · `{high_count}` high · `{medium_count}` medium (fail threshold: `{fail_on}`)",
        "",
    ]

    if not findings:
        lines.append("All analyzed SQL migrations passed zero-downtime lock checks.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Lock Level | Location | Issue |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in findings:
        loc = f"`{f.file_path}:{f.line}`"
        msg = f.message.replace("|", "\\|")
        lines.append(f"| **{f.severity.upper()}** | `{f.rule_id}` | `{f.lock_level}` | {loc} | {msg} |")

    lines.extend(["", "### Safe Zero-Downtime Rewrites", ""])
    for i, f in enumerate(findings, start=1):
        lines.extend(
            [
                f"#### {i}. `{f.rule_id}` (`{f.file_path}:{f.line}`)",
                "```sql",
                f.safe_rewrite,
                "```",
                "",
            ]
        )

    lines.append(
        "_Powered by [SQL Migration Safety Gate](https://apify.com/pricegate/pricegate-8) — zero-retention deterministic analysis._"
    )
    return "\n".join(lines)


def main() -> int:
    raw_paths = os.environ.get("INPUT_PATHS", "migrations/**/*.sql")
    fail_on = os.environ.get("INPUT_FAIL_ON", "HIGH").strip().upper()
    if fail_on not in _SEVERITY_RANK:
        fail_on = "HIGH"

    files = _resolve_sql_files(raw_paths)
    all_findings: list[SQLFinding] = []
    statements_total = 0

    for file_path in files:
        content = Path(file_path).read_text(encoding="utf-8", errors="replace")
        stmt_count, file_findings = audit_sql_file(content, file_path)
        statements_total += stmt_count
        all_findings.extend(file_findings)

    critical_count = sum(1 for f in all_findings if f.severity == "critical")
    high_count = sum(1 for f in all_findings if f.severity == "high")

    threshold_rank = _SEVERITY_RANK[fail_on]
    should_block = any(_SEVERITY_RANK.get(f.severity.upper(), 0) >= threshold_rank for f in all_findings)

    if should_block:
        verdict = "BLOCK"
    elif all_findings:
        verdict = "WARN"
    else:
        verdict = "PASS"

    for f in all_findings:
        level = "error" if f.severity in ("critical", "high") else "warning"
        msg = _escape_gh_cmd(f"[{f.lock_level}] {f.message}")
        print(f"::{level} file={f.file_path},line={f.line},title={f.rule_id}::{msg}")

    if not files:
        print(f"::notice title=SQL Migration Safety Gate::No SQL files matched pattern: {raw_paths}")

    report_md = _build_markdown_report(
        files_scanned=len(files),
        statements_total=statements_total,
        findings=all_findings,
        verdict=verdict,
        fail_on=fail_on,
    )

    _write_step_summary(report_md)
    _write_github_output(
        {
            "verdict": verdict,
            "critical_count": str(critical_count),
            "high_count": str(high_count),
            "report_markdown": report_md,
        }
    )

    print(
        f"SQL Migration Safety Gate: verdict={verdict} files={len(files)} "
        f"statements={statements_total} critical={critical_count} high={high_count}"
    )
    return 1 if verdict == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
