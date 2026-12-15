# SQL Migration Safety Gate

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-SQL%20Migration%20Safety%20Gate-blue?logo=github)](https://github.com/marketplace/actions/sql-migration-safety-gate)
[![Free Online Checker](https://img.shields.io/badge/Try_Online-Free_Checker-38bdf8)](https://pricegate-tools.leijiexuray.workers.dev/sql)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)

Deterministic PostgreSQL migration lock-risk & zero-downtime CI gate. Catches table-locking DDL (`ACCESS EXCLUSIVE` / `SHARE` locks), missing `CONCURRENTLY`, unsafe `SET NOT NULL`, destructive drops, and missing `lock_timeout` in **under 2 seconds** with **zero pip installs** and **zero data retention**.

- **Try Free Online Checker (no signup)**: https://pricegate-tools.leijiexuray.workers.dev/sql
- **Apify Actor (Pay-Per-Event API)**: https://apify.com/pricegate/pricegate-8
- **CI Pro Kit (GitHub workflows + 12 zero-downtime Postgres patterns + pre-commit)**: https://leijiexura.gumroad.com/l/czrwen

## Quickstart

```yaml
name: SQL Migration Safety Gate
on:
  pull_request:
    paths: ['migrations/**/*.sql']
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
