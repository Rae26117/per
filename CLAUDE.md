# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Purpose

This is a **Zabbix Audit Tool** — a single-file Python script that connects to a Zabbix server via its JSON-RPC API, collects configuration data, and generates JSON + HTML audit reports covering permissions, naming conventions, and resource distribution.

## Running the Tool

```powershell
# Install dependencies
pip install -r requirements.txt

# Run the audit (reads config.yaml, writes to ./reports/)
python zabbix_audit.py
```

Output is written to `./reports/zabbix_audit.json` and `./reports/zabbix_audit.html` (paths configurable in `config.yaml`).

## Configuration

Edit `config.yaml` before running:

- `zabbix.url` — Zabbix frontend URL (e.g. `http://host/zabbix`); `/api_jsonrpc.php` is appended automatically
- `zabbix.username` / `zabbix.password` — API credentials (requires Super Admin or sufficient API access)
- `analysis.naming_patterns` — regex rules applied to host/trigger/template names; add or modify entries to match your naming conventions

## Architecture

The script is structured in four layers, top to bottom in `zabbix_audit.py`:

1. **`ZabbixAPI` class** (lines 22–143) — thin JSON-RPC wrapper. `_call()` is the single HTTP entry point. `login()` handles both the Zabbix 5.4+ `username` param and the older `user` param automatically. All `get_*` methods define exactly which fields to fetch (`output`, `select*`).

2. **Analysis functions** (lines 146–312) — pure functions that transform raw API lists into structured dicts. Key functions:
   - `analyze_naming()` — applies config-driven regex patterns to a list of names, returns match counts + length stats
   - `analyze_tags()` — counts tag key/value frequency across any item list (hosts, templates, or triggers)
   - `analyze_permissions()` — maps user group rights to host group names, builds permission matrix
   - `analyze_template_hierarchy()` — identifies root templates and ranks by linked host count
   - `analyze_macros()` — aggregates global, host, and template macros

3. **`run_audit()` function** (lines 319–431) — orchestrates API calls in sequence, then calls all analysis functions and assembles the final `report` dict.

4. **HTML generation** (lines 434–663) — `generate_html()` renders the report dict into a self-contained HTML string. `table()`, `section()`, `pct_bar()`, and `_tag_html()` are helper renderers. No external CSS or JS dependencies.

## API Limits

- Hosts are fetched with `limit: 5000`, templates `2000`, triggers `10000`. Increase these in `get_hosts()` / `get_templates()` / `get_triggers()` if your environment exceeds them.
- Triggers are filtered to `flags: 0` (non-discovered only). Remove the `filter` param to include LLD-generated triggers.
- `role.get` is silently skipped on Zabbix < 5.2 (returns `[]`).
