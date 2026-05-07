#!/usr/bin/env python3
"""
Zabbix Audit Tool
撈取 Zabbix 權限分配、命名規則、Tag/Template/Trigger 分析，輸出 JSON + HTML 報告。
"""

import json
import re
import sys
import os
import requests
import yaml
from datetime import datetime
from collections import defaultdict, Counter
from pathlib import Path


# ---------------------------------------------------------------------------
# Zabbix API Client
# ---------------------------------------------------------------------------

class ZabbixAPI:
    def __init__(self, url: str, timeout: int = 30):
        self.url = url.rstrip("/") + "/api_jsonrpc.php"
        self.timeout = timeout
        self.auth_token = None
        self._req_id = 1
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})

    def _call(self, method: str, params: dict) -> dict:
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
            "id": self._req_id,
        }
        if self.auth_token:
            payload["auth"] = self.auth_token

        self._req_id += 1
        try:
            resp = self.session.post(self.url, json=payload, timeout=self.timeout)
            resp.raise_for_status()
        except requests.RequestException as e:
            raise SystemExit(f"[ERROR] 無法連線到 Zabbix API: {e}")

        data = resp.json()
        if "error" in data:
            err = data["error"]
            raise RuntimeError(f"Zabbix API 錯誤 [{err['code']}]: {err['data']}")
        return data.get("result", {})

    def use_token(self, token: str) -> None:
        self.auth_token = token
        self._token_auth = True
        print(f"[OK] 使用 API Token 連線: {self.url}")

    def login(self, username: str, password: str) -> None:
        self._token_auth = False
        try:
            result = self._call("user.login", {"username": username, "password": password})
        except RuntimeError:
            result = self._call("user.login", {"user": username, "password": password})
        self.auth_token = result
        print(f"[OK] 已登入 Zabbix API: {self.url}")

    def logout(self) -> None:
        if self.auth_token and not getattr(self, "_token_auth", False):
            self._call("user.logout", {})
        self.auth_token = None

    def get_version(self) -> str:
        saved = self.auth_token
        self.auth_token = None
        result = self._call("apiinfo.version", {})
        self.auth_token = saved
        return result

    # --- 資源撈取 ---

    def get_users(self) -> list:
        return self._call("user.get", {
            "output": ["userid", "username", "name", "surname", "roleid",
                       "attempt_failed", "attempt_ip", "attempt_clock",
                       "autologout", "lang", "type"],
            "selectUsrgrps": ["usrgrpid", "name", "gui_access", "users_status"],
            "selectMedias": ["mediatypeid", "sendto", "active"],
        })

    def get_user_groups(self) -> list:
        return self._call("usergroup.get", {
            "output": ["usrgrpid", "name", "gui_access", "users_status", "debug_mode"],
            "selectUsers": ["userid", "username"],
            "selectRights": "extend",
            "selectTagFilters": "extend",
        })

    def get_roles(self) -> list:
        try:
            return self._call("role.get", {
                "output": ["roleid", "name", "type", "readonly"],
                "selectRules": "extend",
            })
        except RuntimeError:
            return []  # Zabbix < 5.2 沒有 role API

    def get_host_groups(self) -> list:
        return self._call("hostgroup.get", {
            "output": ["groupid", "name"],
            "selectHosts": ["hostid", "host"],
        })

    def get_hosts(self) -> list:
        return self._call("host.get", {
            "output": ["hostid", "host", "name", "status", "description",
                       "inventory_mode", "ipmi_authtype"],
            "selectGroups": ["groupid", "name"],
            "selectTags": "extend",
            "selectTemplates": ["templateid", "host"],
            "selectMacros": "extend",
            "selectInterfaces": ["ip", "dns", "port", "type", "main"],
            "selectInventory": "extend",
            "limit": 5000,
        })

    def get_templates(self) -> list:
        return self._call("template.get", {
            "output": ["templateid", "host", "name", "description"],
            "selectGroups": ["groupid", "name"],
            "selectTags": "extend",
            "selectMacros": "extend",
            "selectParentTemplates": ["templateid", "host"],
            "selectHosts": ["hostid", "host"],
            "limit": 2000,
        })

    def get_triggers(self) -> list:
        return self._call("trigger.get", {
            "output": ["triggerid", "description", "expression", "priority",
                       "status", "type", "url", "comments", "templateid"],
            "selectTags": "extend",
            "selectHosts": ["hostid", "host"],
            "filter": {"flags": 0},  # 0 = plain trigger, 4 = discovered
            "limit": 10000,
        })

    def get_macros(self) -> list:
        return self._call("usermacro.get", {
            "output": "extend",
            "globalmacro": True,
        })


# ---------------------------------------------------------------------------
# Analysis Engine
# ---------------------------------------------------------------------------

SEVERITY_MAP = {
    "0": "Not classified",
    "1": "Information",
    "2": "Warning",
    "3": "Average",
    "4": "High",
    "5": "Disaster",
}

GUI_ACCESS_MAP = {
    "0": "System default",
    "1": "Internal",
    "2": "LDAP",
    "3": "Disabled",
}

USER_STATUS_MAP = {
    "0": "Enabled",
    "1": "Disabled",
}

PERMISSION_MAP = {
    "0": "Deny",
    "2": "Read",
    "3": "Read-Write",
}


def match_patterns(name: str, patterns: list) -> list:
    matched = []
    for p in patterns:
        if re.search(p["pattern"], name, re.IGNORECASE):
            matched.append(p["name"])
    return matched


def analyze_naming(items: list, key: str, patterns: list) -> dict:
    names = [item.get(key, "") for item in items if item.get(key)]
    total = len(names)
    if total == 0:
        return {"total": 0, "pattern_matches": {}, "length_stats": {}, "samples": []}

    lengths = [len(n) for n in names]
    pattern_counts = defaultdict(int)
    for name in names:
        matched = match_patterns(name, patterns)
        if matched:
            for m in matched:
                pattern_counts[m] += 1
        else:
            pattern_counts["(無符合規則)"] += 1

    return {
        "total": total,
        "pattern_matches": {
            k: {"count": v, "pct": round(v / total * 100, 1)}
            for k, v in sorted(pattern_counts.items(), key=lambda x: -x[1])
        },
        "length_stats": {
            "min": min(lengths),
            "max": max(lengths),
            "avg": round(sum(lengths) / total, 1),
        },
        "samples": names[:10],
    }


def analyze_tags(items: list) -> dict:
    key_counter = Counter()
    value_counter = defaultdict(Counter)
    for item in items:
        for tag in item.get("tags", []):
            k = tag.get("tag", "")
            v = tag.get("value", "")
            key_counter[k] += 1
            if v:
                value_counter[k][v] += 1

    return {
        "total_items_with_tags": sum(1 for i in items if i.get("tags")),
        "total_items": len(items),
        "unique_keys": len(key_counter),
        "top_keys": [
            {
                "key": k,
                "count": c,
                "top_values": value_counter[k].most_common(5),
            }
            for k, c in key_counter.most_common(20)
        ],
    }


def analyze_permissions(user_groups: list, host_groups: list) -> dict:
    hg_map = {hg["groupid"]: hg["name"] for hg in host_groups}
    perm_matrix = []

    for ug in user_groups:
        rights = ug.get("rights", [])
        tag_filters = ug.get("tagFilters", [])
        perm_matrix.append({
            "group_id": ug["usrgrpid"],
            "group_name": ug["name"],
            "gui_access": GUI_ACCESS_MAP.get(str(ug.get("gui_access", 0)), "Unknown"),
            "status": USER_STATUS_MAP.get(str(ug.get("users_status", 0)), "Unknown"),
            "debug_mode": ug.get("debug_mode") == "1",
            "member_count": len(ug.get("users", [])),
            "members": [u["username"] for u in ug.get("users", [])],
            "host_group_permissions": [
                {
                    "host_group": hg_map.get(r["id"], f"[已刪除 ID:{r['id']}]"),
                    "permission": PERMISSION_MAP.get(str(r.get("permission", 0)), "Unknown"),
                }
                for r in rights
            ],
            "tag_filters": tag_filters,
        })

    return {"user_groups": perm_matrix}


def analyze_template_hierarchy(templates: list) -> dict:
    parent_map = defaultdict(list)
    host_count = defaultdict(int)

    for tmpl in templates:
        tid = tmpl["templateid"]
        host_count[tid] = len(tmpl.get("hosts", []))
        for parent in tmpl.get("parentTemplates", []):
            parent_map[parent["templateid"]].append(tid)

    roots = [t for t in templates if not t.get("parentTemplates")]
    return {
        "total": len(templates),
        "root_templates": len(roots),
        "with_hosts": sum(1 for t in templates if t.get("hosts")),
        "most_used": sorted(
            [{"name": t["host"], "host_count": host_count[t["templateid"]]}
             for t in templates],
            key=lambda x: -x["host_count"]
        )[:15],
    }


def analyze_macros(global_macros: list, hosts: list, templates: list) -> dict:
    host_macro_keys = Counter()
    for host in hosts:
        for m in host.get("macros", []):
            host_macro_keys[m.get("macro", "")] += 1

    tmpl_macro_keys = Counter()
    for tmpl in templates:
        for m in tmpl.get("macros", []):
            tmpl_macro_keys[m.get("macro", "")] += 1

    return {
        "global_macros": [
            {"macro": m["macro"], "value": m.get("value", ""), "description": m.get("description", "")}
            for m in global_macros
        ],
        "host_macro_top": host_macro_keys.most_common(20),
        "template_macro_top": tmpl_macro_keys.most_common(20),
    }


# ---------------------------------------------------------------------------
# Main Audit Runner
# ---------------------------------------------------------------------------

def run_audit(cfg: dict) -> dict:
    zbx_cfg = cfg["zabbix"]
    api = ZabbixAPI(zbx_cfg["url"], zbx_cfg.get("timeout", 30))
    if zbx_cfg.get("api_token"):
        api.use_token(zbx_cfg["api_token"])
    else:
        api.login(zbx_cfg["username"], zbx_cfg["password"])

    version = api.get_version()
    print(f"[INFO] Zabbix 版本: {version}")

    print("[INFO] 撈取資料中...")
    users = api.get_users()
    print(f"       Users: {len(users)}")
    user_groups = api.get_user_groups()
    print(f"       User Groups: {len(user_groups)}")
    roles = api.get_roles()
    print(f"       Roles: {len(roles)}")
    host_groups = api.get_host_groups()
    print(f"       Host Groups: {len(host_groups)}")
    hosts = api.get_hosts()
    print(f"       Hosts: {len(hosts)}")
    templates = api.get_templates()
    print(f"       Templates: {len(templates)}")
    triggers = api.get_triggers()
    print(f"       Triggers: {len(triggers)}")
    global_macros = api.get_macros()
    print(f"       Global Macros: {len(global_macros)}")

    api.logout()

    naming_cfg = cfg.get("analysis", {}).get("naming_patterns", {})
    host_patterns = naming_cfg.get("host", [])
    trigger_patterns = naming_cfg.get("trigger", [])
    template_patterns = naming_cfg.get("template", [])

    print("[INFO] 分析中...")
    report = {
        "meta": {
            "generated_at": datetime.now().isoformat(),
            "zabbix_url": zbx_cfg["url"],
            "zabbix_version": version,
        },
        "summary": {
            "users": len(users),
            "user_groups": len(user_groups),
            "roles": len(roles),
            "host_groups": len(host_groups),
            "hosts": len(hosts),
            "templates": len(templates),
            "triggers": len(triggers),
            "global_macros": len(global_macros),
        },
        "permissions": analyze_permissions(user_groups, host_groups),
        "roles": [
            {
                "roleid": r["roleid"],
                "name": r["name"],
                "type": {"1": "User", "2": "Admin", "3": "Super Admin"}.get(str(r.get("type")), "?"),
                "readonly": r.get("readonly") == "1",
                "rules": r.get("rules", {}),
            }
            for r in roles
        ],
        "users": [
            {
                "userid": u["userid"],
                "username": u["username"],
                "display_name": f"{u.get('name', '')} {u.get('surname', '')}".strip(),
                "type": {"1": "User", "2": "Admin", "3": "Super Admin"}.get(str(u.get("type")), "?"),
                "groups": [g["name"] for g in u.get("usrgrps", [])],
                "media_count": len(u.get("medias", [])),
            }
            for u in users
        ],
        "host_analysis": {
            "naming": analyze_naming(hosts, "host", host_patterns),
            "tags": analyze_tags(hosts),
            "status_dist": dict(Counter(
                "Monitored" if h.get("status") == "0" else "Not monitored"
                for h in hosts
            )),
            "inventory_mode_dist": dict(Counter(
                {"-1": "Disabled", "0": "Manual", "1": "Automatic"}.get(str(h.get("inventory_mode", -1)), "?")
                for h in hosts
            )),
            "host_groups": [
                {"name": hg["name"], "host_count": len(hg.get("hosts", []))}
                for hg in sorted(host_groups, key=lambda x: -len(x.get("hosts", [])))
            ],
        },
        "template_analysis": {
            "naming": analyze_naming(templates, "host", template_patterns),
            "tags": analyze_tags(templates),
            "hierarchy": analyze_template_hierarchy(templates),
        },
        "trigger_analysis": {
            "naming": analyze_naming(triggers, "description", trigger_patterns),
            "tags": analyze_tags(triggers),
            "severity_dist": dict(Counter(
                SEVERITY_MAP.get(str(t.get("priority", 0)), "Unknown")
                for t in triggers
            )),
            "status_dist": dict(Counter(
                "Enabled" if t.get("status") == "0" else "Disabled"
                for t in triggers
            )),
            "template_vs_host": {
                "from_template": sum(1 for t in triggers if t.get("templateid") != "0"),
                "host_only": sum(1 for t in triggers if t.get("templateid") == "0"),
            },
        },
        "macro_analysis": analyze_macros(global_macros, hosts, templates),
    }

    return report


# ---------------------------------------------------------------------------
# HTML Report Generator
# ---------------------------------------------------------------------------

def pct_bar(pct: float) -> str:
    color = "#4caf50" if pct >= 50 else "#ff9800" if pct >= 20 else "#f44336"
    return (
        f'<div style="background:#e0e0e0;border-radius:4px;height:14px;width:200px;display:inline-block;">'
        f'<div style="background:{color};width:{min(pct,100):.0f}%;height:100%;border-radius:4px;"></div>'
        f'</div> <small>{pct:.1f}%</small>'
    )


def table(headers: list, rows: list) -> str:
    th = "".join(f"<th>{h}</th>" for h in headers)
    trs = ""
    for row in rows:
        trs += "<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>"
    return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"


def section(title: str, content: str, icon: str = "") -> str:
    return f"""
<div class="section">
  <h2>{icon} {title}</h2>
  {content}
</div>"""


def generate_html(report: dict) -> str:
    meta = report["meta"]
    summ = report["summary"]

    # Summary cards
    cards = "".join(
        f'<div class="card"><div class="card-num">{v}</div><div class="card-label">{k}</div></div>'
        for k, v in [
            ("Users", summ["users"]),
            ("User Groups", summ["user_groups"]),
            ("Roles", summ["roles"]),
            ("Host Groups", summ["host_groups"]),
            ("Hosts", summ["hosts"]),
            ("Templates", summ["templates"]),
            ("Triggers", summ["triggers"]),
            ("Global Macros", summ["global_macros"]),
        ]
    )

    # Permissions table
    perm_rows = []
    for ug in report["permissions"]["user_groups"]:
        hg_perms = "<br>".join(
            f"{p['host_group']}: <b>{p['permission']}</b>"
            for p in ug["host_group_permissions"]
        ) or "(無)"
        members = ", ".join(ug["members"]) or "(無成員)"
        perm_rows.append([
            ug["group_name"],
            ug["gui_access"],
            ug["status"],
            "Yes" if ug["debug_mode"] else "No",
            ug["member_count"],
            members,
            hg_perms,
        ])
    perm_section = section("權限分配 Permission Matrix", table(
        ["User Group", "GUI Access", "Status", "Debug", "Members", "Member List", "Host Group 權限"],
        perm_rows
    ), "🔐")

    # Roles
    role_rows = [[r["name"], r["type"], "Yes" if r["readonly"] else "No"] for r in report["roles"]]
    roles_section = section("角色 Roles", table(["Role Name", "Type", "Read-only"], role_rows), "👤") if role_rows else ""

    # Users
    user_rows = [[u["username"], u["display_name"], u["type"], ", ".join(u["groups"]), u["media_count"]]
                 for u in report["users"]]
    users_section = section("使用者清單 Users", table(
        ["Username", "Display Name", "Type", "Groups", "Media Count"], user_rows
    ), "👥")

    # Host naming
    ha = report["host_analysis"]
    hn = ha["naming"]
    host_pattern_rows = [
        [k, v["count"], pct_bar(v["pct"])]
        for k, v in hn.get("pattern_matches", {}).items()
    ]
    host_status_rows = [[k, v] for k, v in ha["status_dist"].items()]
    host_inv_rows = [[k, v] for k, v in ha["inventory_mode_dist"].items()]
    hg_rows = [[hg["name"], hg["host_count"]] for hg in ha["host_groups"][:20]]

    host_section = section("Host 分析", f"""
<h3>命名規則統計（共 {hn['total']} 台）</h3>
{table(['規則', '數量', '佔比'], host_pattern_rows)}
<h3>監控狀態</h3>
{table(['Status', 'Count'], host_status_rows)}
<h3>Inventory Mode</h3>
{table(['Mode', 'Count'], host_inv_rows)}
<h3>Host Groups（依主機數排序）</h3>
{table(['Host Group', 'Host Count'], hg_rows)}
<h3>Host Tag 分析</h3>
{_tag_html(ha['tags'])}
""", "🖥️")

    # Template
    ta = report["template_analysis"]
    tn = ta["naming"]
    tmpl_pattern_rows = [
        [k, v["count"], pct_bar(v["pct"])]
        for k, v in tn.get("pattern_matches", {}).items()
    ]
    th2 = ta["hierarchy"]
    most_used_rows = [[t["name"], t["host_count"]] for t in th2["most_used"]]
    tmpl_section = section("Template 分析", f"""
<h3>命名規則統計（共 {tn['total']} 個）</h3>
{table(['規則', '數量', '佔比'], tmpl_pattern_rows)}
<h3>Template 使用統計</h3>
{table(['指標', '數量'], [
    ['總 Templates', th2['total']],
    ['Root Templates（無父 Template）', th2['root_templates']],
    ['有關聯 Hosts', th2['with_hosts']],
])}
<h3>最常用 Templates</h3>
{table(['Template', 'Host 數'], most_used_rows)}
<h3>Template Tag 分析</h3>
{_tag_html(ta['tags'])}
""", "📋")

    # Trigger
    tra = report["trigger_analysis"]
    trn = tra["naming"]
    trig_pattern_rows = [
        [k, v["count"], pct_bar(v["pct"])]
        for k, v in trn.get("pattern_matches", {}).items()
    ]
    sev_rows = [[k, v] for k, v in sorted(tra["severity_dist"].items(), key=lambda x: -x[1])]
    trig_src = tra["template_vs_host"]
    trig_section = section("Trigger 分析", f"""
<h3>命名規則統計（共 {trn['total']} 個）</h3>
{table(['規則', '數量', '佔比'], trig_pattern_rows)}
<h3>Severity 分佈</h3>
{table(['Severity', 'Count'], sev_rows)}
<h3>來源</h3>
{table(['來源', 'Count'], [
    ['繼承自 Template', trig_src['from_template']],
    ['Host 自定義', trig_src['host_only']],
])}
<h3>Trigger Tag 分析</h3>
{_tag_html(tra['tags'])}
""", "⚡")

    # Macros
    ma = report["macro_analysis"]
    global_macro_rows = [[m["macro"], m["value"][:50] + "..." if len(m["value"]) > 50 else m["value"],
                          m["description"][:40]] for m in ma["global_macros"]]
    host_macro_rows = [[k, c] for k, c in ma["host_macro_top"][:20]]
    tmpl_macro_rows = [[k, c] for k, c in ma["template_macro_top"][:20]]
    macro_section = section("Macro 分析", f"""
<h3>Global Macros（共 {len(ma['global_macros'])} 個）</h3>
{table(['Macro', 'Value', 'Description'], global_macro_rows) if global_macro_rows else '<p>(無)</p>'}
<h3>Host 最常用 Macros</h3>
{table(['Macro Key', 'Host 數'], host_macro_rows) if host_macro_rows else '<p>(無)</p>'}
<h3>Template 最常用 Macros</h3>
{table(['Macro Key', 'Template 數'], tmpl_macro_rows) if tmpl_macro_rows else '<p>(無)</p>'}
""", "⚙️")

    return f"""<!DOCTYPE html>
<html lang="zh-TW">
<head>
<meta charset="utf-8">
<title>Zabbix Audit Report</title>
<style>
  body {{ font-family: "Segoe UI", Arial, sans-serif; background: #f5f5f5; margin: 0; color: #333; }}
  header {{ background: #d32f2f; color: white; padding: 24px 32px; }}
  header h1 {{ margin: 0; font-size: 1.8rem; }}
  header p {{ margin: 4px 0 0; opacity: .85; font-size: .9rem; }}
  .container {{ max-width: 1400px; margin: 24px auto; padding: 0 24px; }}
  .cards {{ display: flex; flex-wrap: wrap; gap: 16px; margin-bottom: 24px; }}
  .card {{ background: white; border-radius: 8px; padding: 20px 28px; text-align: center;
           box-shadow: 0 1px 4px rgba(0,0,0,.12); min-width: 120px; }}
  .card-num {{ font-size: 2rem; font-weight: bold; color: #d32f2f; }}
  .card-label {{ font-size: .8rem; color: #666; margin-top: 4px; }}
  .section {{ background: white; border-radius: 8px; padding: 24px;
              box-shadow: 0 1px 4px rgba(0,0,0,.12); margin-bottom: 24px; }}
  .section h2 {{ margin: 0 0 16px; color: #d32f2f; border-bottom: 2px solid #eee; padding-bottom: 8px; }}
  .section h3 {{ color: #555; margin: 20px 0 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .88rem; }}
  th {{ background: #d32f2f; color: white; padding: 8px 12px; text-align: left; }}
  td {{ padding: 7px 12px; border-bottom: 1px solid #eee; vertical-align: top; }}
  tr:hover td {{ background: #fafafa; }}
  .tag-chip {{ display: inline-block; background: #e3f2fd; color: #1565c0;
               border-radius: 12px; padding: 2px 10px; font-size: .8rem;
               margin: 2px; }}
</style>
</head>
<body>
<header>
  <h1>Zabbix Audit Report</h1>
  <p>伺服器：{meta['zabbix_url']} &nbsp;|&nbsp; 版本：{meta['zabbix_version']} &nbsp;|&nbsp; 產生時間：{meta['generated_at']}</p>
</header>
<div class="container">
  <div class="cards">{cards}</div>
  {perm_section}
  {roles_section}
  {users_section}
  {host_section}
  {tmpl_section}
  {trig_section}
  {macro_section}
</div>
</body>
</html>"""


def _tag_html(tag_data: dict) -> str:
    if not tag_data.get("top_keys"):
        return "<p>(無 Tag 資料)</p>"
    rows = []
    for item in tag_data["top_keys"]:
        top_vals = " ".join(
            f'<span class="tag-chip">{v}({c})</span>'
            for v, c in item["top_values"]
        ) or "(無值)"
        rows.append([item["key"], item["count"], top_vals])
    total = tag_data["total_items"]
    with_tags = tag_data["total_items_with_tags"]
    return f"""
<p>共 {total} 個項目，其中 {with_tags} 個有 Tag（{with_tags/total*100:.1f}%），{tag_data['unique_keys']} 個不同 Key。</p>
{table(['Tag Key', '出現次數', '常見 Values'], rows)}"""


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

def main():
    cfg_path = Path(__file__).parent / "config.yaml"
    if not cfg_path.exists():
        sys.exit(f"[ERROR] 找不到設定檔：{cfg_path}")

    with open(cfg_path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    report = run_audit(cfg)

    out_dir = Path(cfg["output"].get("directory", "./reports"))
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / cfg["output"]["json_filename"]
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"[OK] JSON 報告已儲存：{json_path}")

    html_path = out_dir / cfg["output"]["html_filename"]
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(generate_html(report))
    print(f"[OK] HTML 報告已儲存：{html_path}")
    print(f"\n完成！請用瀏覽器開啟：{html_path.resolve()}")


if __name__ == "__main__":
    main()
