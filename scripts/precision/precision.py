"""The v0.1 precision sample (cli#21): build the labelling sheet from audit results, and compute
the numbers that decide the v0.1 tag (D2). Standard library only; run with `python3 -I`.

  precision.py sheet  <results-dir> <labels.csv> <companion.jsonl> [--seed N]
  precision.py report <labels.csv>
  precision.py verdict <results-dir> <consensus.json> [--also <pre-fix-results-dir>]
                                                       Addenda C, D: the pre-registered verdict; with
                                                       --also, the rows the fix removed (Addendum D)

<results-dir> holds one folder per server with `audit.json` (audit -f json) and `fastassert.lock`.
labels.csv carries pointers and labels only; the companion file (kept private) carries each row's
schema snippet and description, for reading while labelling.
"""

import csv
import hashlib
import json
import math
import os
import random
import re
import sys

COLUMNS = ["server", "rule", "severity", "detail", "tool", "param", "roles", "group", "blind",
           "agent_label", "agent_reason", "spec_ok", "founder_label", "founder_note"]
LABELLED = ("high", "medium", "low")
ROLES_PREFIX = "MCP02.roles."
BLIND_N = 20
D2_POOLED, D2_RULE, D2_MIN_POOLED, D2_MIN_RULE = 0.90, 0.80, 20, 10


def parse_pointer(ptr):
    """role[@view]/<entry>[#/json/pointer] -> (role, entry, parameter); entry may be kind/key."""
    head, _, frag = ptr.partition("#")
    role, _, entry = head.partition("/")
    return role, entry, _param_path(frag)


COMBINATORS = ("oneOf", "anyOf", "allOf")


def _param_path(frag):
    """The parameter path in a schema pointer: properties joined by ".", array items as "[]", so
    nested parameters stay distinct (a[].b, a.c). A combinator branch keeps its index (oneOf[1].x)
    and a tuple position its number (a[1]), so two branches are two parameters (Addendum C)."""
    toks = [t.replace("~1", "/").replace("~0", "~") for t in frag.split("/")[1:]]
    parts, i = [], 0
    while i < len(toks):
        t, nxt = toks[i], toks[i + 1] if i + 1 < len(toks) else None
        if t == "properties" and nxt is not None:
            parts.append(nxt)
            i += 2
            continue
        if t in COMBINATORS and nxt is not None and nxt.isdigit():
            parts.append("%s[%s]" % (t, nxt))
            i += 2
            continue
        if t == "prefixItems" and nxt is not None and nxt.isdigit():
            if parts:
                parts[-1] += "[%s]" % nxt
            else:
                parts.append("[%s]" % nxt)
            i += 2
            continue
        if t == "items" and parts:
            parts[-1] += "[]"
        i += 1
    return ".".join(parts)


def detail_of(message):
    m = re.search(r"\[([a-z0-9-]+)\]$", message)
    return m.group(1) if m else ""


def _unesc(key):
    """Undo poisonrule.escKey (% then ~ then / then #), in reverse order."""
    return key.replace("%23", "#").replace("~1", "/").replace("~0", "~").replace("%25", "%")


def _lock_entry(lock, role, entry):
    kind, key = ("tools", entry)
    if "/" in entry and entry.split("/", 1)[0] in ("prompts", "resources"):
        kind, key = entry.split("/", 1)
    key = _unesc(key)
    base_role = role.split("@", 1)[0]
    for e in lock.get(kind, []) or []:
        if e.get("role") == base_role and key in (e.get("name"), e.get("uri"), e.get("uriTemplate")):
            return e
    return None


def _resolve(doc, frag):
    """Resolve an RFC 6901 pointer fragment (/inputSchema/properties/a~1b/items) in doc."""
    cur = doc
    for tok in frag.split("/")[1:]:
        tok = tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(cur, list) and tok.isdigit() and int(tok) < len(cur):
            cur = cur[int(tok)]
        else:
            return None
    return cur


def _snippet(entry, frag):
    if entry is None:
        return {}
    return {"description": entry.get("description") or "", "param_schema": _resolve(entry, frag) if frag else None,
            "annotations": entry.get("annotations")}


def row_order(r):
    """build_rows' row order (the labeller input follows it)."""
    return (r["rule"], r["detail"], r["param"], r["server"], r["tool"], r["roles"])


def build_rows(results_dir, seed=21, companion=None):
    """One row per unique (server, rule, detail, entry, parameter); roles-family rows stay per role."""
    rows, seen = [], {}
    for server in sorted(os.listdir(results_dir)):
        d = os.path.join(results_dir, server)
        audit = os.path.join(d, "audit.json")
        if not os.path.isfile(audit):
            continue
        with open(audit) as f:
            doc = json.load(f)
        lock = {}
        if os.path.isfile(os.path.join(d, "fastassert.lock")):
            with open(os.path.join(d, "fastassert.lock")) as f:
                lock = json.load(f)
        for fd in doc.get("findings", []):
            sev = fd.get("severity", "")
            if sev not in LABELLED:
                continue
            role, entry, param = parse_pointer(fd["location"]["pointer"])
            frag = fd["location"]["pointer"].partition("#")[2]
            rule, detail = fd["id"], detail_of(fd.get("message", ""))
            per_role = rule.startswith(ROLES_PREFIX)
            key = (server, rule, detail, entry, param, role if per_role else "")
            if key in seen:
                r = seen[key]
                roles = set(r["roles"].split(";")) | {role}
                r["roles"] = ";".join(sorted(roles))
                continue
            snip = _snippet(_lock_entry(lock, role, entry), frag)
            # Rows with the same rule, detail, parameter path and schema on one server are one judgement.
            # The full path (cli#21): blocks[].url and cta.url are different parameters.
            group = hashlib.sha256(json.dumps([server, rule, detail, param, snip.get("param_schema"),
                                               role if per_role else ""], sort_keys=True).encode()).hexdigest()[:10]
            r = {c: "" for c in COLUMNS}
            r.update(server=server, rule=rule, severity=sev, detail=detail, tool=entry, param=param,
                     roles=role, group=group, blind="0")
            seen[key] = r
            rows.append(r)
            if companion is not None:
                companion.append({"server": server, "rule": rule, "detail": detail, "tool": entry,
                                  "param": param, "group": group, **snip})
    rows.sort(key=row_order)
    high = [i for i, r in enumerate(rows) if r["severity"] == "high"]
    for i in random.Random(seed).sample(high, min(BLIND_N, len(high))):
        rows[i]["blind"] = "1"
    return rows


def write_csv(out, rows):
    w = csv.DictWriter(out, fieldnames=COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({c: r.get(c, "") for c in COLUMNS})


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, mid - half), min(1.0, mid + half)


def stats(rows):
    """tp over every labelled row; unsure and fp count against."""
    lab = [r for r in rows if r["founder_label"] in ("tp", "fp", "unsure")]
    tp = sum(1 for r in lab if r["founder_label"] == "tp")
    n = len(lab)
    lo, hi = wilson(tp, n)
    return {"tp": tp, "n": n, "fp": sum(1 for r in lab if r["founder_label"] == "fp"),
            "unsure": sum(1 for r in lab if r["founder_label"] == "unsure"),
            "p": tp / n if n else 0.0, "lo": lo, "hi": hi}


def _by(rows, key):
    out = {}
    for r in rows:
        out.setdefault(key(r), []).append(r)
    return out


def server_averaged(rows):
    per = [stats(rs)["p"] for rs in _by(rows, lambda r: r["server"]).values() if stats(rs)["n"]]
    return sum(per) / len(per) if per else 0.0


def gate(rows):
    """D2: pooled HIGH >= 90% over >= 20 rows; every rule, and every (rule, detail), with n >= 10
    at >= 80% (a rule split across details is still judged as a rule: (rule, "*")); and no HIGH row
    left unlabelled."""
    high = [r for r in rows if r["severity"] == "high"]
    unlabelled = sum(1 for r in high if r["founder_label"] not in ("tp", "fp", "unsure"))
    pooled = stats(high)
    below = []
    groups = list(_by(high, lambda r: (r["rule"], "*")).items()) + list(_by(high, lambda r: (r["rule"], r["detail"])).items())
    for k, rs in sorted(groups):
        s = stats(rs)
        if s["n"] >= D2_MIN_RULE and s["p"] < D2_RULE and k not in below:
            below.append(k)
    ok = unlabelled == 0 and pooled["n"] >= D2_MIN_POOLED and pooled["p"] >= D2_POOLED and not below
    return {"pass": ok, "pooled": pooled, "below": below, "unlabelled": unlabelled,
            "server_averaged": server_averaged(high)}


def inherit(rows):
    """A row left unlabelled takes the founder label of a labelled row in its group."""
    by = {}
    for r in rows:
        if r.get("founder_label") and r.get("group"):
            by.setdefault(r["group"], r["founder_label"])
    out = []
    for r in rows:
        r = dict(r)
        if not r.get("founder_label") and r.get("group") in by:
            r["founder_label"] = by[r["group"]]
        out.append(r)
    return out


# Name lists copied from the cli repo's rules/core/schema/ YAML (keep in step):
# MCP02.schema.unconstrained-string.yaml params.exec (params.note on cli#99),
# MCP02.schema.path-unbounded.yaml params.path, MCP02.schema.url-unbounded.yaml params.url.
EXEC_TOKENS = {"cmd", "command", "exec", "shell", "script", "eval", "sql", "image", "entrypoint"}
PATH_TOKENS = {"path", "file", "filename", "filepath", "dir", "directory", "folder"}
URL_TOKENS = {"url", "uri", "endpoint", "href", "link", "webhook"}
NOTE_TOKENS = {"message", "comment", "note", "title", "description", "label", "element", "reason", "summary"}


def tokens(name):
    """A port of internal/rules/tokens.go Tokens: split on camelCase (an acronym run stays whole,
    URLPath is url,path; a run keeps a trailing plural s, URLs is urls) and on '_', '-', '.' and
    ASCII digits; lower-case ASCII only; bytes >= 0x80 stay inside a token. Works on UTF-8 bytes,
    as Go does."""
    b = name.encode("utf-8")
    out, start = [], -1

    def up(c):
        return 65 <= c <= 90

    def low(c):
        return 97 <= c <= 122

    def flush(start, end):
        if 0 <= start < end:
            out.append(bytes(c + 32 if up(c) else c for c in b[start:end]).decode("utf-8", "surrogateescape"))

    for i, c in enumerate(b):
        if c in (0x5F, 0x2D, 0x2E) or 48 <= c <= 57:
            flush(start, i)
            start = -1
            continue
        if start < 0:
            start = i
            continue
        if up(c) and i > 0:
            p = b[i - 1]
            if low(p) or p >= 0x80:
                flush(start, i)
                start = i
            elif up(p) and i + 1 < len(b) and low(b[i + 1]):
                # UR|LPath splits before the L; URL|s does not (a plural keeps its run).
                if b[i + 1] != 0x73 or (i + 2 < len(b) and low(b[i + 2])):
                    flush(start, i)
                    start = i
    flush(start, len(b))
    return out


def strip(t):
    """A port of schemarule.strip: drop one trailing plural s from a token of more than two bytes."""
    return t[:-1] if len(t.encode("utf-8")) > 2 and t.endswith("s") else t


def _prop_name(param):
    """The last property name of a row's parameter path (a.b[].c -> c). A property name that itself
    contains "." would diverge from Go's nameAt, which reads the raw pointer segment; no row in
    the sample has one."""
    return param.split(".")[-1].replace("[]", "")


def _last_token(param):
    ts = tokens(_prop_name(param))
    return strip(ts[-1]) if ts else ""


def remedy_b(r):
    """Severity this row would have under Addendum B (founder, 2026-11-16, set before labelling)."""
    if r["rule"].endswith("unconstrained-string") and r["detail"] == "destructive-hint":
        return "info" if _last_token(r["param"]) in NOTE_TOKENS else "medium"
    return r["severity"]


def _is_note(name):
    """schemarule.isNote (cli#99): the last token is a note word and no earlier token is an exec,
    path or url word, so sql_description and file_title are not notes."""
    ts = tokens(name)
    if not ts or strip(ts[-1]) not in NOTE_TOKENS:
        return False
    return not any(strip(t) in EXEC_TOKENS | PATH_TOKENS | URL_TOKENS for t in ts[:-1])


def _is_camel_jsonpath(name):
    """schemarule.classify's cli#99 shortcut: a separator-free camelCase name of exactly two tokens,
    json then path (jsonPath, JSONPath), is a JSONPath expression, not a filesystem path; json_path,
    json2Path (digits split tokens) and prefixed names such as packageJsonPath stay paths."""
    ts = tokens(name)
    return (len(ts) == 2 and strip(ts[1]) == "path" and ts[0] == "json"
            and not any(c in name for c in "_-.0123456789"))


def remedy_v01(r):
    """Severity a HIGH row would have under the v0.1 rules built on cli#99, simulated on the
    labelled row (only HIGH rows are meaningful: it cannot see findings cli#99 adds or re-ranks):
    Addendum B with the note list guarded by exec, path and url words; url-unbounded MEDIUM; a
    camelCase jsonPath leaves the path class: INFO on a non-destructive tool, unconstrained-string
    MEDIUM on a destructive one, as the binary does. The labels carry no destructive flag, so a row
    without a `destructive` column ("1"/"0") reports medium; it is not HIGH either way. Confirm
    with the branch binary."""
    rule, name = r["rule"], _prop_name(r["param"])
    if rule.endswith("unconstrained-string") and r["detail"] == "destructive-hint":
        return "info" if _is_note(name) else "medium"
    if rule.endswith("url-unbounded"):
        return "medium"
    if rule.endswith("path-unbounded") and _is_camel_jsonpath(name):
        return "info" if r.get("destructive") == "0" else "medium"
    return r["severity"]


def macro(rows):
    """Unweighted mean of HIGH precision across (rule, detail) pairs that have labels."""
    ps = [stats(rs)["p"] for rs in _by([r for r in rows if r["severity"] == "high"],
                                       lambda r: (r["rule"], r["detail"])).values() if stats(rs)["n"]]
    return sum(ps) / len(ps) if ps else 0.0


def flip_rate(rows):
    both = [r for r in rows if r["founder_label"] and r["agent_label"]]
    return sum(1 for r in both if r["founder_label"] != r["agent_label"]) / len(both) if both else 0.0


def blind_agreement(rows):
    b = [r for r in rows if r["blind"] == "1" and r["founder_label"] and r["agent_label"]]
    return sum(1 for r in b if r["founder_label"] == r["agent_label"]) / len(b) if b else 0.0


def _pct(x):
    return "%.0f%%" % (100 * x)


def _pct1(x):
    return "%.1f%%" % (100 * x)


def _remedy_line(rows, remedy=None, wilson_ci=False):
    remedy = remedy or remedy_b
    hi = [r for r in rows if r["severity"] == "high" and remedy(r) == "high"]
    st = stats(hi)
    if not st["n"]:
        return "no HIGH rows left"
    ci = " (95%% Wilson %s to %s)" % (_pct(st["lo"]), _pct(st["hi"])) if wilson_ci else ""
    return "%d/%d = %s%s" % (st["tp"], st["n"], _pct1(st["p"]), ci)


def report(rows):
    g = gate(rows)
    p = g["pooled"]
    out = ["## Gate (D2)", "",
           "- Pooled HIGH: %d/%d = %s (95%% Wilson %s to %s); server-averaged %s" % (
               p["tp"], p["n"], _pct1(p["p"]), _pct(p["lo"]), _pct(p["hi"]), _pct(g["server_averaged"])),
           "- Macro-average over (rule, detail): %s (context only; D2 gates on pooled and per-rule)" % _pct(macro(rows)),
           "- Under Addendum B (label/note fields INFO, other destructive-hint strings MEDIUM): HIGH %s" % _remedy_line(rows),
           "- Simulated v0.1 rules (Addendum B, url-unbounded MEDIUM, camelCase jsonPath not a path): HIGH %s"
           " \u2014 simulated; confirm with the branch binary" % _remedy_line(rows, remedy_v01, wilson_ci=True),
           "- Rules or (rule, detail) below 80%% at n >= 10 (* = the whole rule): %s" % (", ".join("%s [%s]" % k for k in g["below"]) or "none"),
           "- Unlabelled HIGH rows: %d" % g["unlabelled"],
           "- Verdict: **%s**" % ("PASS: tag" if g["pass"] else "FAIL: fix before the tag"),
           "- Claude pre-labels vs labels of record (disagreement): %s; Claude pre-labels on the blind 20 vs labels of record (agreement): %s" % (
               (_pct(flip_rate(rows)), _pct(blind_agreement(rows))) if any(r.get("agent_label") for r in rows)
               else ("n/a (no pre-labels in this file)",) * 2), "",
           "## Per (rule, detail, severity)", "", "| rule | detail | severity | tp | fp | unsure | n | precision | 95% Wilson |",
           "|---|---|---|---|---|---|---|---|---|"]
    for (rule, detail, sev), rs in sorted(_by(rows, lambda r: (r["rule"], r["detail"], r["severity"])).items()):
        s = stats(rs)
        out.append("| %s | %s | %s | %d | %d | %d | %d | %s | %s to %s |" % (
            rule, detail or "-", sev, s["tp"], s["fp"], s["unsure"], s["n"], _pct(s["p"]), _pct(s["lo"]), _pct(s["hi"])))
    out += ["", "## Per server (HIGH)", "", "| server | tp | n | precision |", "|---|---|---|---|"]
    for server, rs in sorted(_by([r for r in rows if r["severity"] == "high"], lambda r: r["server"]).items()):
        s = stats(rs)
        out.append("| %s | %d | %d | %s |" % (server, s["tp"], s["n"], _pct(s["p"])))
    return "\n".join(out) + "\n"


VERDICT_MAX_FP_PER_SERVER, VERDICT_MIN_FINDINGS, VERDICT_MIN_SERVERS = 3, 20, 3
VERDICT_FLOOR = (4, 5)  # pooled precision >= 80%, compared in integers
VERDICT_MAX_REMOVED_TP = 3  # Addendum D, decision 4: removed findings labelled tp or tied, per server


def _row_key(r):
    """build_rows' own key: a roles-family row stays per role."""
    return (r["server"], r["rule"], r["detail"], r["tool"], r["param"],
            r["roles"] if r["rule"].startswith(ROLES_PREFIX) else "")


def removed_rows(results_dir, also_dir, companion=None):
    """Addendum D (cli#21): the HIGH rows of the pre-fix replay (also_dir) with no HIGH row of the same
    key (server, rule, detail, tool, parameter, role) in results_dir. The diff is by row, never by group:
    a group spans tools, so a removed row would hide in a surviving group. Removed rows are grouped as
    build_rows groups them, under ids salted with "removed" so none equals a results_dir group.

    Fails closed (ValueError), so a missing or wrong replay never reads as "the fix removed nothing":
    the two folders must differ and hold the same servers (folders with an audit.json), each also_dir
    server needs its fastassert.lock, and every HIGH row of results_dir must be in also_dir (the fix only
    removes rows). A findings-capped row is never a removed finding: it names no parameter."""
    if os.path.realpath(results_dir) == os.path.realpath(also_dir):
        raise ValueError("--also is the same folder as the results")
    have, had = _servers(results_dir), _servers(also_dir)
    if have != had:
        raise ValueError("the pre-fix replay must hold the same servers; only in results: %s; only in --also: %s"
                         % (" ".join(sorted(have - had)) or "-", " ".join(sorted(had - have)) or "-"))
    nolock = sorted(s for s in had if not os.path.isfile(os.path.join(also_dir, s, "fastassert.lock")))
    if nolock:
        raise ValueError("--also servers with no fastassert.lock: %s" % " ".join(nolock))
    kept = {_row_key(r) for r in build_rows(results_dir) if r["severity"] == "high"}
    comp = [] if companion is not None else None
    before = [r for r in build_rows(also_dir, companion=comp) if r["severity"] == "high"]
    new = kept - {_row_key(r) for r in before}
    if new:
        raise ValueError("%d HIGH rows of the results are not in --also (wrong folder or binary, or a tool past the"
                         " 64-findings cap before the fix), e.g. %s" % (len(new), "/".join(sorted(new)[0])))
    out = [dict(r, group=_salted(r["group"])) for r in before
           if _row_key(r) not in kept and r["detail"] != "findings-capped"]
    if companion is not None:
        companion.extend(dict(c, group=_salted(c["group"])) for c in comp)
    return out


def _servers(d):
    return {s for s in os.listdir(d) if os.path.isfile(os.path.join(d, s, "audit.json"))}


def _salted(group):
    return hashlib.sha256(json.dumps(["removed", group]).encode()).hexdigest()[:10]


def _tally(rows, label):
    tp = sum(1 for r in rows if label(r) == "tp")
    n = len(rows)
    lo, hi = wilson(tp, n)
    return {"tp": tp, "fp": n - tp, "n": n, "p": tp / n if n else None, "lo": lo, "hi": hi}


def verdict(results_dir, consensus, also=None):
    """Addendum C's pre-registered verdict. A finding is a deduplicated HIGH row of build_rows (the
    HIGH count's unit); it takes its group's label. Every tie counts fp, whatever the founder chose;
    unsure counts fp. Order, first match wins: FAIL if a server has more than 3 fp; TOO-SMALL under 20
    findings or 3 servers with HIGH; FAIL under 80% pooled; else PASS. With also (Addendum D, the pre-fix
    replay of the same servers), the rows the fix removed are tallied per server, a tie as tie, and a first
    line applies: FAIL if a server has more than 3 removed findings labelled tp or tied. Raises ValueError
    on a server with no fastassert.lock, a HIGH or removed finding with no label, or a malformed consensus."""
    record, ties = consensus.get("record") if isinstance(consensus, dict) else None, \
        consensus.get("ties") if isinstance(consensus, dict) else None
    if not isinstance(record, dict) or not isinstance(ties, list):
        raise ValueError("consensus: record must be an object and ties a list")
    if any(v not in ("tp", "fp", "unsure") for v in record.values()):
        raise ValueError("consensus: a record label is not tp, fp or unsure")
    if not all(isinstance(t, dict) and isinstance(t.get("group"), str) for t in ties):
        raise ValueError("consensus: every tie needs a group")
    tie_groups = {t["group"] for t in ties}
    founder = {t["group"]: t.get("founder") for t in ties}
    for d in sorted(os.listdir(results_dir)):
        has_audit = os.path.isfile(os.path.join(results_dir, d, "audit.json"))  # a server, as build_rows reads it
        if has_audit and not os.path.isfile(os.path.join(results_dir, d, "fastassert.lock")):
            raise ValueError("%s has no fastassert.lock" % d)
    high = [r for r in build_rows(results_dir) if r["severity"] == "high"]
    raw = 0  # HIGH findings as audit.json lists them; the unit is the deduplicated row, so they must agree
    for d in sorted(os.listdir(results_dir)):
        p = os.path.join(results_dir, d, "audit.json")
        if os.path.isfile(p):
            with open(p) as f:
                raw += sum(1 for fd in json.load(f).get("findings", []) if fd.get("severity") == "high")
    if raw != len(high):
        raise ValueError("%d HIGH findings in the audits but %d deduplicated rows: report the unit before scoring"
                         % (raw, len(high)))
    missing = sorted({r["group"] for r in high if r["group"] not in record and r["group"] not in tie_groups})
    if missing:
        raise ValueError("HIGH groups with no label: %s" % " ".join(missing))

    def label(r):
        return "fp" if r["group"] in tie_groups else record[r["group"]]

    def founder_label(r):
        return founder.get(r["group"]) if r["group"] in tie_groups else record[r["group"]]

    removed = None
    if also is not None:
        rem = removed_rows(results_dir, also)
        unlabelled = sorted({r["group"] for r in rem if r["group"] not in record and r["group"] not in tie_groups})
        if unlabelled:
            raise ValueError("removed groups with no label: %s" % " ".join(unlabelled))
        rem_server = {}
        for r in rem:
            t = rem_server.setdefault(r["server"], {"findings": 0, "tp": 0, "fp": 0, "unsure": 0, "tie": 0})
            t["findings"] += 1
            t["tie" if r["group"] in tie_groups else record[r["group"]]] += 1
        removed = {"per_server": dict(sorted(rem_server.items())), "groups": len({r["group"] for r in rem}),
                   "founder_ties": {r["group"]: founder.get(r["group"]) for r in rem if r["group"] in tie_groups}}

    per_server = {s: _tally(rs, label) for s, rs in sorted(_by(high, lambda r: r["server"]).items())}
    first = {}
    for r in high:
        first.setdefault(r["group"], r)
    pooled = _tally(high, label)
    max_fp = max((v["fp"] for v in per_server.values()), default=0)
    max_rem = max((v["tp"] + v["tie"] for v in removed["per_server"].values()), default=0) if removed else 0
    if max_rem > VERDICT_MAX_REMOVED_TP:
        v = "FAIL"
        why = "a server has %d removed findings labelled tp or tied (more than %d): the fix hid real files" % (
            max_rem, VERDICT_MAX_REMOVED_TP)
    elif max_fp > VERDICT_MAX_FP_PER_SERVER:
        v = "FAIL"
        why = "a server has %d false-positive HIGH findings (more than %d)" % (max_fp, VERDICT_MAX_FP_PER_SERVER)
    elif pooled["n"] < VERDICT_MIN_FINDINGS or len(per_server) < VERDICT_MIN_SERVERS:
        v = "TOO-SMALL"
        why = "%d HIGH findings on %d servers (need %d and %d)" % (pooled["n"], len(per_server), VERDICT_MIN_FINDINGS,
                                                                  VERDICT_MIN_SERVERS)
    elif pooled["tp"] * VERDICT_FLOOR[1] < pooled["n"] * VERDICT_FLOOR[0]:
        v, why = "FAIL", "pooled HIGH precision %d/%d is under 80%%" % (pooled["tp"], pooled["n"])
    else:
        v, why = "PASS", "pooled HIGH precision %d/%d, at most %d false positives on one server" % (
            pooled["tp"], pooled["n"], max_fp)
    ps = [x["p"] for x in per_server.values()]
    out = {
        "servers_with_high": len(per_server),
        "per_server": per_server,
        "max_fp_per_server": max_fp,
        "server_averaged": sum(ps) / len(ps) if ps else None,
        "pooled_findings": pooled,
        "pooled_patterns": _tally(list(first.values()), label),
        "by_rule_detail": {"%s|%s" % k: _tally(rs, label)
                           for k, rs in sorted(_by(high, lambda r: (r["rule"], r["detail"])).items())},
        "sensitivity_founder_ties": None if any(r["group"] in tie_groups and founder.get(r["group"]) is None
                                                for r in high) else _tally(high, founder_label),
        "raw_high_findings": raw,
        "ties": len({r["group"] for r in high if r["group"] in tie_groups}),
        "verdict": v,
        "why": why,
    }
    if removed is not None:
        out["removed"] = removed
    return out


def _read(path):
    """A working labels file, or the published pointers file (docs/precision/v0.1/labels.csv),
    whose `label` column is the label of record and which has no pre-labels."""
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        if "label" in r and "founder_label" not in r:
            r["founder_label"] = r["label"]
        for c in COLUMNS:
            r.setdefault(c, "")
    return rows


def main(argv):
    if len(argv) >= 4 and argv[0] == "sheet":
        seed = int(argv[argv.index("--seed") + 1]) if "--seed" in argv else 21
        companion = []
        if os.path.exists(argv[2]):
            sys.stderr.write("%s exists; it may hold the founder's labels. Move it away first.\n" % argv[2])
            return 1
        rows = build_rows(argv[1], seed, companion)
        with open(argv[2], "x", newline="") as f:
            write_csv(f, rows)
        with open(argv[3], "w") as f:
            for c in companion:
                f.write(json.dumps(c, sort_keys=True) + "\n")
        print("%d rows (%d HIGH, %d blind)" % (len(rows), sum(r["severity"] == "high" for r in rows),
                                               sum(r["blind"] == "1" for r in rows)))
        return 0
    also = None
    if argv[:1] == ["verdict"] and len(argv) == 5 and argv[3] == "--also":
        also, argv = argv[4], argv[:3]
    if len(argv) == 3 and argv[0] == "verdict":
        try:
            with open(argv[2]) as f:
                cons = json.load(f)
            if also is not None and not os.path.isdir(also):
                raise ValueError("--also %s is not a folder" % also)
            out = verdict(argv[1], cons, also)
        except (OSError, ValueError) as e:
            sys.stderr.write("verdict: %s\n" % e)
            return 2
        print(json.dumps(out, indent=1, sort_keys=True))
        return 0
    if len(argv) >= 2 and argv[0] == "report":
        rows = inherit(_read(argv[1]))
        sys.stdout.write(report(rows))
        return 0 if gate(rows)["pass"] else 1
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
