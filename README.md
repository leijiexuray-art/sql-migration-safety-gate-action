# SQL Migration Safety Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-SQL%20Migration%20Safety%20Gate-blue?logo=github)](https://github.com/marketplace/actions/sql-migration-safety-gate)
[![Free Online Checker](https://img.shields.io/badge/Try_Online-Free_Checker-38bdf8)](https://pricegate-tools.leijiexuray.workers.dev/sql)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Python%20stdlib)-brightgreen)]()

Deterministic PostgreSQL migration lock-risk & zero-downtime CI gate. Catches table-locking DDL (`ACCESS EXCLUSIVE` / `SHARE` locks), missing `CONCURRENTLY`, unsafe `SET NOT NULL`, column type table rewrites, destructive drops, and unbounded writes in **under 2 seconds** with **zero pip installs** and **zero data retention**.

- **Try Free Online Checker + Safe Rewrite SQL (no signup)**: https://pricegate-tools.leijiexuray.workers.dev/sql
- **Apify Actor (Pay-Per-Event API & MCP)**: https://apify.com/pricegate/pricegate-8
- **PostgreSQL Lock-Gate & OpenAPI CI Pro Kit (`$29` — GitHub workflows + 12 zero-downtime Postgres patterns + pre-commit)**: https://leijiexura.gumroad.com/l/czrwen

## Quickstart

```yaml
name: SQL Migration Safety Gate
on:
  pull_request:
    paths: ['migrations/**/*.sql', 'supabase/migrations/**/*.sql', 'prisma/migrations/**/*.sql']
jobs:
  sql-safety:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: leijiexuray-art/sql-migration-safety-gate-action@main
        with:
          paths: 'migrations/**/*.sql'
          fail_on: 'HIGH'
```

## What It Catches

| Pattern | Postgres Lock | Zero-Downtime Alternative |
| :--- | :--- | :--- |
| `CREATE INDEX` without `CONCURRENTLY` | `SHARE` (blocks writes) | `CREATE INDEX CONCURRENTLY` outside transaction block |
| `DROP INDEX` without `CONCURRENTLY` | `ACCESS EXCLUSIVE` | `DROP INDEX CONCURRENTLY` |
| `ALTER COLUMN ... TYPE` | `ACCESS EXCLUSIVE` (table rewrite) | Expand-and-contract dual-write column migration |
| `ADD COLUMN ... NOT NULL` (no default) / `SET NOT NULL` | `ACCESS EXCLUSIVE` (full scan) | `CHECK (col IS NOT NULL) NOT VALID` + `VALIDATE CONSTRAINT` (PG 12+) |
| `DROP TABLE` / `TRUNCATE` / `DROP COLUMN` | `ACCESS EXCLUSIVE` | Two-phase unused column deprecation before drop |
| `UPDATE` / `DELETE` without `WHERE` | Row-wide locks + WAL bloat | Batched `ctid` / keyset pagination updates |

## Deep-Dive Production Guides

- [CREATE INDEX CONCURRENTLY Without Blocking Writes](https://pricegate-tools.leijiexuray.workers.dev/guides/postgres-create-index-concurrently)
- [Add NOT NULL & Change Column Types Without Downtime](https://pricegate-tools.leijiexuray.workers.dev/guides/postgres-add-not-null-without-downtime)
- [Running Concurrent Indexes in Alembic & Prisma](https://pricegate-tools.leijiexuray.workers.dev/guides/alembic-prisma-create-index-concurrently)
- [Changing PostgreSQL Column Types Without a Table Rewrite](https://pricegate-tools.leijiexuray.workers.dev/guides/postgres-alter-column-type-without-table-rewrite)
