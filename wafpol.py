#!/usr/bin/env python3
"""wafpol.py - helper for the ODH WAF re-creation lab (Application Gateway WAF_v2).

Commands
  triage <policy.json> [--md FILE] [--csv FILE]
      Classify every exclusion and rule override in a CRS 3.x / DRS 2.1 policy
      against DRS 2.2 and say what to do with it: Drop, Narrow, Validate or Review.
  fresh  <policy.json> [--location LOC] [--mode Detection|Prevention]
      Print a PUT body for a NEW DRS 2.2 policy that keeps the source policy's
      settings, custom rules and non-core rule sets (for example Bot Manager),
      but starts with no exclusions and no rule overrides.
  strip  <policy.json> [--location LOC] [--mode Detection|Prevention]
      Print a PUT body that copies the policy as it is (to clone it, or to flip
      the mode) without read-only properties.

Input: JSON from `az rest --method get` on the policy, or from
`az network application-gateway waf-policy show`.

Rule data: Microsoft Learn "Application Gateway WAF CRS and DRS rule groups and
rules" and "Upgrade CRS or DRS ruleset version", checked December 2026.
Rule sets change; re-check those pages before relying on the verdicts.
"""
import argparse
import csv
import json
import sys

# Every rule ID in DRS 2.2 (PL1 and PL2).
DRS22_ALL = {
    "200002", "200003", "911100", "920100", "920120", "920121", "920160", "920170", "920171",
    "920180", "920181", "920190", "920200", "920201", "920210", "920220", "920230", "920240",
    "920260", "920270", "920271", "920280", "920290", "920300", "920310", "920311", "920320",
    "920330", "920340", "920341", "920350", "920420", "920430", "920440", "920450", "920470",
    "920480", "920500", "920530", "920620", "921110", "921120", "921130", "921140", "921150",
    "921151", "921160", "921190", "921200", "921422", "930100", "930110", "930120", "930130",
    "931100", "931110", "931120", "931130", "932100", "932105", "932110", "932115", "932120",
    "932130", "932140", "932150", "932160", "932170", "932171", "932180", "933100", "933110",
    "933120", "933130", "933140", "933150", "933151", "933160", "933170", "933180", "933200",
    "933210", "934100", "941100", "941101", "941110", "941120", "941130", "941140", "941150",
    "941160", "941170", "941180", "941190", "941200", "941210", "941220", "941230", "941240",
    "941250", "941260", "941270", "941280", "941290", "941300", "941310", "941320", "941330",
    "941340", "941350", "941360", "941370", "941380", "942100", "942110", "942120", "942140",
    "942150", "942160", "942170", "942180", "942190", "942200", "942210", "942220", "942230",
    "942240", "942250", "942260", "942270", "942280", "942290", "942300", "942310", "942320",
    "942330", "942340", "942350", "942360", "942361", "942370", "942380", "942390", "942400",
    "942410", "942430", "942440", "942450", "942470", "942480", "942500", "942510", "943100",
    "943110", "943120", "944100", "944110", "944120", "944130", "944200", "944210", "944240",
    "944250", "99001001", "99001002", "99001003", "99001004", "99001005", "99001006", "99001007",
    "99001008", "99001009", "99001010", "99001011", "99001012", "99001013", "99001014", "99001015",
    "99001016", "99001017", "99001018", "99001019", "99005002", "99005003", "99005004", "99005005",
    "99005006", "99030001", "99030002", "99030003", "99030004", "99030005", "99030006", "99031001",
    "99031002", "99031003", "99031004", "99031005", "99031006", "99032001", "99032002"
}

# DRS 2.2 rules at paranoia level 2: present, but disabled by default.
DRS22_PL2 = {
    "920121", "920200", "920201", "920230", "920271", "920300", "920320", "920341", "920420",
    "921151", "921422", "931100", "931130", "933151", "941101", "941120", "941150", "941320",
    "941330", "941340", "941380", "942110", "942120", "942150", "942180", "942200", "942210",
    "942260", "942300", "942310", "942330", "942340", "942361", "942370", "942380", "942390",
    "942400", "942410", "942430", "942440", "942450", "942470", "942480", "942510", "944200",
    "944210", "944240", "944250", "99001001", "99001002", "99001003", "99001004", "99001005",
    "99001006", "99001007", "99001008", "99001009", "99001010", "99001011", "99001012", "99001013",
    "99001014", "99001015", "99001016", "99001017", "99001019", "99005002", "99005003", "99005004",
    "99005005", "99005006", "99030001", "99030002", "99030003", "99030004", "99030005", "99030006",
    "99031001", "99031002", "99031003", "99031004", "99031005", "99031006", "99032002"
}

# OWASP rules that DRS 2.2 replaces with Microsoft-authored rules (both off by default).
REPLACED_BY = {
    "942110": "99031001", "942150": "99031003", "942260": "99031004", "942340": "99031006",
    "942430": "99031005", "942440": "99031002", "941120": "99032001", "931130": "99032002",
}

# CRS group name -> DRS group name, as used by Microsoft's documented upgrade script.
CRS_TO_DRS_GROUP = {
    "REQUEST-930-APPLICATION-ATTACK-LFI": "LFI",
    "REQUEST-931-APPLICATION-ATTACK-RFI": "RFI",
    "REQUEST-932-APPLICATION-ATTACK-RCE": "RCE",
    "REQUEST-933-APPLICATION-ATTACK-PHP": "PHP",
    "REQUEST-941-APPLICATION-ATTACK-XSS": "XSS",
    "REQUEST-942-APPLICATION-ATTACK-SQLI": "SQLI",
    "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION": "FIX",
    "REQUEST-944-APPLICATION-ATTACK-JAVA": "JAVA",
    "REQUEST-921-PROTOCOL-ATTACK": "PROTOCOL-ATTACK",
    "REQUEST-911-METHOD-ENFORCEMENT": "METHOD-ENFORCEMENT",
    "REQUEST-920-PROTOCOL-ENFORCEMENT": "PROTOCOL-ENFORCEMENT",
    "REQUEST-913-SCANNER-DETECTION": None,  # no DRS equivalent
    "Known-CVEs": "MS-ThreatIntel-CVEs",
    "General": "General",
}
CORE_TYPES = {"OWASP", "Microsoft_DefaultRuleSet"}
LEGACY_NAME_VARS = {
    "RequestArgNames": "RequestArgValues",
    "RequestCookieNames": "RequestCookieValues",
    "RequestHeaderNames": "RequestHeaderValues",
}
CASE_SENSITIVE_VARS = ("RequestArg", "RequestCookie")  # query/body/cookie selectors (CRS 3.2+)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def props_of(policy):
    return policy.get("properties", policy)


def drs_group(name):
    if name in CRS_TO_DRS_GROUP:
        return CRS_TO_DRS_GROUP[name]
    return name  # already a DRS group name


def pl_of(rule_id):
    if rule_id not in DRS22_ALL:
        return "removed"
    return "PL2" if rule_id in DRS22_PL2 else "PL1"


def selector_notes(var, sel):
    notes = []
    if var in LEGACY_NAME_VARS:
        notes.append(f"use {LEGACY_NAME_VARS[var]} instead of {var}")
    if var.startswith(CASE_SENSITIVE_VARS) and sel not in ("*", None, ""):
        notes.append("selector is case-sensitive on CRS 3.2+/DRS")
    return "; ".join(notes)


def rule_verdict(rule_id, kind, state=None, action=None):
    """Return (verdict, reason) for one rule referenced by an exclusion or override."""
    pl = pl_of(rule_id)
    repl = REPLACED_BY.get(rule_id)
    repl_txt = f" (replaced by {repl}, also off by default)" if repl else ""
    if pl == "removed":
        return ("Drop", "rule doesn't exist in DRS 2.2; carrying it over makes the policy update fail")
    if kind == "exclusion":
        if pl == "PL2":
            return ("Drop", "PL2 rule is disabled by default in DRS 2.2" + repl_txt
                    + "; keep only if you deliberately enable it")
        return ("Validate", "PL1 rule stays active; keep only if DRS 2.2 logs show the same match for this app, "
                "and put it in that app's policy only")
    # override
    disabled = (state or "Disabled") == "Disabled"
    if pl == "PL2":
        if disabled:
            return ("Drop", "PL2 rule is already disabled by default in DRS 2.2" + repl_txt)
        return ("Review", f"opts in to a PL2 rule (state {state}, action {action}); keep only if intended, "
                "validate in Log first")
    if disabled:
        return ("Review", "disables a PL1 rule for every app on the policy; prefer a narrow per-rule exclusion "
                "based on DRS 2.2 logs, or re-enable it")
    if (action or "") == "Log":
        return ("Review", "PL1 rule is in Log mode, so it doesn't count toward blocking; remove this override "
                "once the logs look clean, before switching to Prevention")
    return ("Review", f"changes a PL1 rule's action/state ({state}/{action}); confirm it's still needed")


def triage(policy):
    p = props_of(policy)
    rows = []
    mr = p.get("managedRules") or {}
    sets = mr.get("managedRuleSets") or []
    core = [s for s in sets if s.get("ruleSetType") in CORE_TYPES]
    header = {
        "name": policy.get("name", "(policy)"),
        "ruleset": ", ".join(f"{s.get('ruleSetType')} {s.get('ruleSetVersion')}" for s in sets) or "(none)",
        "mode": (p.get("policySettings") or {}).get("mode"),
        "settings": p.get("policySettings") or {},
        "custom_rules": [c.get("name") for c in (p.get("customRules") or [])],
        "other_sets": [f"{s.get('ruleSetType')} {s.get('ruleSetVersion')}" for s in sets
                       if s.get("ruleSetType") not in CORE_TYPES],
        "exceptions": len(mr.get("exceptions") or []),
    }

    # Exclusions
    for i, ex in enumerate(mr.get("exclusions") or [], 1):
        item = f"E{i}"
        var, op, sel = ex.get("matchVariable"), ex.get("selectorMatchOperator"), ex.get("selector")
        match = f"{var} {op} '{sel}'"
        note = selector_notes(var, sel)
        scopes = ex.get("exclusionManagedRuleSets") or []
        if not scopes:
            rows.append([item, "Exclusion", "Global (all rules)", match, "-", "-", "-", "Narrow",
                         "global exclusions are carried over unchanged and switch off every rule for this field; "
                         "replace with per-rule exclusions once DRS 2.2 logs show which rules match", note])
            continue
        for sc in scopes:
            rs = f"{sc.get('ruleSetType')} {sc.get('ruleSetVersion')}"
            if sc.get("ruleSetType") not in CORE_TYPES:
                rows.append([item, "Exclusion", rs, match, "-", "-", "-", "Review",
                             "exclusion for a non-core rule set (e.g. Bot Manager); copy it separately", note])
                continue
            groups = sc.get("ruleGroups") or []
            if not groups:
                rows.append([item, "Exclusion", f"{rs} (whole rule set)", match, "-", "-", "-", "Narrow",
                             "applies to the entire rule set; narrow to the rules DRS 2.2 logs show", note])
                continue
            for g in groups:
                gname = g.get("ruleGroupName")
                dg = drs_group(gname)
                rules = g.get("rules") or []
                if dg is None:
                    rows.append([item, "Exclusion", rs, match, gname, "(none)", "-", "Drop",
                                 "group has no DRS 2.2 equivalent", note])
                    continue
                if not rules:
                    rows.append([item, "Exclusion", rs, match, gname, dg, "-", "Narrow",
                                 "excludes the whole rule group; limit it to the specific rules DRS 2.2 logs show",
                                 note])
                    continue
                for r in rules:
                    rid = str(r.get("ruleId"))
                    verdict, why = rule_verdict(rid, "exclusion")
                    rows.append([item, "Exclusion", rs, match, f"{gname} / {rid}", dg, pl_of(rid), verdict, why,
                                 note])

    # Rule overrides
    n = 0
    for s in core:
        rs = f"{s.get('ruleSetType')} {s.get('ruleSetVersion')}"
        for g in s.get("ruleGroupOverrides") or []:
            gname = g.get("ruleGroupName")
            dg = drs_group(gname)
            rules = g.get("rules") or []
            if not rules:
                n += 1
                rows.append([f"O{n}", "Override", rs, "whole group", gname, dg or "(none)", "-",
                             "Drop" if dg is None else "Review",
                             "group has no DRS 2.2 equivalent" if dg is None
                             else "disables an entire rule group; re-check in DRS 2.2 logs before carrying it", ""])
                continue
            for r in rules:
                n += 1
                rid = str(r.get("ruleId"))
                if dg is None:
                    rows.append([f"O{n}", "Override", rs, f"state {r.get('state')}", f"{gname} / {rid}", "(none)",
                                 pl_of(rid), "Drop", "group has no DRS 2.2 equivalent", ""])
                    continue
                verdict, why = rule_verdict(rid, "override", r.get("state"), r.get("action"))
                desc = f"state {r.get('state') or 'Disabled'}" + (f", action {r['action']}" if r.get("action") else "")
                rows.append([f"O{n}", "Override", rs, desc, f"{gname} / {rid}", dg, pl_of(rid), verdict, why, ""])
    return header, rows


COLUMNS = ["Item", "Type", "Applies to", "Match / change", "CRS group / rule", "DRS 2.2 group",
           "DRS 2.2 PL", "Verdict", "Why", "Also fix"]


def render_md(header, rows):
    out = [f"# WAF policy triage: {header['name']}", "",
           f"- Current rule set(s): {header['ruleset']}; mode: {header['mode']}",
           f"- Custom rules ({len(header['custom_rules'])}): {', '.join(header['custom_rules']) or 'none'} "
           "- a per-listener policy doesn't inherit these; copy them into every per-app policy",
           "- Policy settings to copy: " + ", ".join(f"{k}={v}" for k, v in header["settings"].items()
                                                  if v is not None),
           ]
    if header["other_sets"]:
        out.append(f"- Other managed rule sets to copy: {', '.join(header['other_sets'])}")
    if header["exceptions"]:
        out.append(f"- Managed rule exceptions: {header['exceptions']} - re-create them against DRS 2.2")
    counts = {}
    for r in rows:
        counts[r[7]] = counts.get(r[7], 0) + 1
    out.append("- Verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    out += ["", "| " + " | ".join(COLUMNS) + " |", "|" + "---|" * len(COLUMNS)]
    for r in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |")
    out += ["", "Verdicts: Drop = don't carry over. Narrow = keep the intent but scope it to specific rules. "
            "Validate = keep only if DRS 2.2 Detection logs show the same match for that app. "
            "Review = a deliberate decision is needed."]
    return "\n".join(out) + "\n"


def clean(obj):
    if isinstance(obj, dict):
        return {k: clean(v) for k, v in obj.items() if v is not None}
    if isinstance(obj, list):
        return [clean(v) for v in obj]
    return obj


def body_base(policy, location):
    loc = location or policy.get("location")
    if not loc:
        sys.exit("location not found in the input; pass --location")
    body = {"location": loc}
    if policy.get("tags"):
        body["tags"] = policy["tags"]
    return body


def cmd_fresh(policy, location, mode):
    p = props_of(policy)
    mr = p.get("managedRules") or {}
    others = [s for s in (mr.get("managedRuleSets") or []) if s.get("ruleSetType") not in CORE_TYPES]
    settings = dict(p.get("policySettings") or {})
    settings["mode"] = mode or "Detection"
    settings.setdefault("state", "Enabled")
    body = body_base(policy, location)
    body["properties"] = clean({
        "policySettings": settings,
        "customRules": p.get("customRules") or [],
        "managedRules": {
            "managedRuleSets": [{"ruleSetType": "Microsoft_DefaultRuleSet", "ruleSetVersion": "2.2"}] + others,
            "exclusions": [],
        },
    })
    return body


def cmd_strip(policy, location, mode):
    p = props_of(policy)
    keep = {k: p[k] for k in ("policySettings", "customRules", "managedRules") if p.get(k) is not None}
    if mode:
        keep.setdefault("policySettings", {})["mode"] = mode
    body = body_base(policy, location)
    body["properties"] = clean(keep)
    return body


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("triage")
    t.add_argument("policy")
    t.add_argument("--md")
    t.add_argument("--csv")
    for name in ("fresh", "strip"):
        s = sub.add_parser(name)
        s.add_argument("policy")
        s.add_argument("--location")
        s.add_argument("--mode", choices=["Detection", "Prevention"])
    a = ap.parse_args()
    policy = load(a.policy)
    if a.cmd == "triage":
        header, rows = triage(policy)
        md = render_md(header, rows)
        if a.md:
            with open(a.md, "w", encoding="utf-8") as f:
                f.write(md)
        if a.csv:
            with open(a.csv, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(COLUMNS)
                w.writerows(rows)
        print(md)
    elif a.cmd == "fresh":
        print(json.dumps(cmd_fresh(policy, a.location, a.mode), indent=2))
    else:
        print(json.dumps(cmd_strip(policy, a.location, a.mode), indent=2))


if __name__ == "__main__":
    main()
