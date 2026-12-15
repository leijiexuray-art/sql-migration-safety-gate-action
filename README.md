# SQL Migration Safety Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-SQL%20Migration%20Safety%20Gate-blue?logo=github)](https://github.com/marketplace/actions/sql-migration-safety-gate)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Python%20stdlib)-brightgreen)]()

Deterministic PostgreSQL migration lock-risk & zero-downtime CI gate. Catches table-locking DDL (`ACCESS EXCLUSIVE` / `SHARE` locks), missing `CONCURRENTLY`, unsafe `SET NOT NULL`, destructive drops, and missing `lock_timeout` in **under 2 seconds** with **zero pip installs** and **zero data retention**.

## Quickstart

```yaml
name: SQL Migration Safety Gate

on:
  pull_request:
    paths:
      - 'migrations/**/*.sql'

jobs:
  sql-safety:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit PostgreSQL Migrations
        uses: leijiexuray-art/sql-migration-safety-gate-action@v1
        with:
          paths: 'migrations/**/*.sql'
          fail_on: 'HIGH'
```

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `paths` | `migrations/**/*.sql` | Glob pattern(s) for SQL migration files (comma or newline separated). |
| `fail_on` | `HIGH` | Minimum severity that fails the workflow (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NONE`). |
| `license_key` | `""` | Optional PriceGate Pro license key. |

## Outputs

| Output | Description |
| :--- | :--- |
| `verdict` | Gate verdict: `PASS`, `WARN`, or `BLOCK`. |
| `critical_count` | Number of `CRITICAL` findings. |
| `high_count` | Number of `HIGH` findings. |
| `report_markdown` | Full Markdown audit report with safe zero-downtime rewrites. |

## Built-in Deterministic Rules

| Rule ID | Severity | Lock Level | What It Catches |
| :--- | :--- | :--- | :--- |
| `PG-INDEX-NO-CONCURRENTLY` | `CRITICAL` | `SHARE` | `CREATE [UNIQUE] INDEX` without `CONCURRENTLY` (blocks all writes). |
| `PG-ALTER-COLUMN-TYPE` | `CRITICAL` | `ACCESS EXCLUSIVE` | `ALTER TABLE ... ALTER COLUMN ... TYPE` (full table rewrite). |
| `PG-DESTRUCTIVE-DROP` | `CRITICAL` | `ACCESS EXCLUSIVE` | `DROP TABLE`, `TRUNCATE`, or `ALTER TABLE ... DROP COLUMN`. |
| `PG-DROP-INDEX-NO-CONCURRENTLY` | `HIGH` | `ACCESS EXCLUSIVE` | `DROP INDEX` without `CONCURRENTLY` (blocks reads & writes). |
| `PG-ADD-NOT-NULL-NO-DEFAULT` | `HIGH` | `ACCESS EXCLUSIVE` | `ADD COLUMN ... NOT NULL` without `DEFAULT`, or `SET NOT NULL` without a prior `NOT VALID` check constraint. |
| `PG-UNBOUNDED-DML` | `HIGH` | `ROW EXCLUSIVE` | `UPDATE` or `DELETE` without a `WHERE` clause. |
| `PG-NO-LOCK-TIMEOUT` | `MEDIUM` | `NONE` | DDL executed without a preceding `SET lock_timeout`. |

## Serverless API & Apify Actor

Need to run this gate programmatically from webhooks, CI pipelines outside GitHub, or AI coding agents?

- **Apify Actor (Pay-Per-Event)**: [https://apify.com/pricegate/pricegate-8](https://apify.com/pricegate/pricegate-8)

## Pro License

This GitHub Action is MIT-licensed and free for open-source and individual repositories. For organizations needing custom rule packs, monorepo policy presets, SARIF compliance exports, and priority support, configure `license_key` in your workflow or contact PriceGate Pro.
