"""cli#21 held-out (Addenda A and C): 4-of-6 consensus, Fleiss kappa, precision with Wilson CIs.

Usage: python3 -I consensus.py <labellers-dir> <labeller-input.jsonl> <out.json> [founder-ties.json]
       python3 -I consensus.py ties <labellers-dir> <labeller-input.jsonl>
Same method as the in-sample report: label of record = >=4 of 6 agree; fewer is a tie
for the founder; unsure counts against FastAssert. Writes only <out.json>.

`ties` prints the tied groups' input rows, in input order, for the founder's tie-break: no
votes, no counts and no precision, and each row's `findings` count is dropped (Addendum C).
For Addenda C and D every precision figure comes from `precision.py verdict`, not from <out.json>:
in Addendum D the input also holds the groups the fix removed (HIGH before the fix), which <out.json>
counts as HIGH; its kappa, unanimous and tie counts cover every labelled group.
"""
import csv, json, math, os, sys
from collections import Counter

LABELLERS = ["fable", "opus", "sonnet", "gemini", "codex", "grok"]
CATS = ["tp", "fp", "unsure"]


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    mid = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, mid - half), min(1.0, mid + half)


def fleiss(table):
    n = sum(table[0].values())
    N = len(table)
    pj = {c: sum(t[c] for t in table) / (N * n) for c in CATS}
    Pi = [(sum(t[c] ** 2 for c in CATS) - n) / (n * (n - 1)) for t in table]
    Pbar = sum(Pi) / N
    Pe = sum(v * v for v in pj.values())
    return (Pbar - Pe) / (1 - Pe) if Pe < 1 else 1.0


def tally(ldir, inp):
    """(input rows, labels per labeller, record, table, ties) with no founder labels applied."""
    rows = [json.loads(l) for l in open(inp)]
    groups = [r["group"] for r in rows]
    labels = {}
    for who in LABELLERS:
        got = {r["group"]: r["label"] for r in csv.DictReader(open(os.path.join(ldir, who, "labels.csv")))}
        if sorted(got) != sorted(groups) or any(v not in CATS for v in got.values()):
            sys.exit("%s: labels do not match the input (groups or values)" % who)
        labels[who] = got

    table, record, ties = [], {}, []
    for g in groups:
        c = Counter(labels[w][g] for w in LABELLERS)
        table.append({k: c.get(k, 0) for k in CATS})
        top, k = c.most_common(1)[0]
        if k >= 4:
            record[g] = top
        else:
            ties.append(g)
    return rows, labels, record, table, ties


def ties_rows(ldir, inp):
    rows, _, _, _, ties = tally(ldir, inp)
    tied = set(ties)
    return [{k: v for k, v in r.items() if k != "findings"} for r in rows if r["group"] in tied]


def main(ldir, inp, out, ties_file=None):
    rows, labels, record, table, ties = tally(ldir, inp)

    broken = {}
    if ties_file:
        broken = json.load(open(ties_file))
        if set(broken) != set(ties) or any(v not in CATS for v in broken.values()):
            sys.exit("founder ties must cover exactly the ties: %s" % ties)
        record.update(broken)

    def prec(sel, weight=False):
        lab = [r for r in sel if r["group"] in record]
        w = (lambda r: r["findings"]) if weight else (lambda r: 1)
        n = sum(w(r) for r in lab)
        tp = sum(w(r) for r in lab if record[r["group"]] == "tp")
        lo, hi = wilson(tp, n)
        return {"tp": tp, "n": n, "p": tp / n if n else None, "lo": lo, "hi": hi,
                "ties": sum(1 for r in sel if r["group"] not in record)}

    by = {}
    for r in rows:
        by.setdefault((r["severity"], r["rule"], r["detail"]), []).append(r)
    high = [r for r in rows if r["severity"] == "high"]
    servers = {}
    for r in high:
        servers.setdefault(r["server"], []).append(r)
    per_server = {s: prec(rs) for s, rs in sorted(servers.items())}
    ps = [v["p"] for v in per_server.values() if v["n"]]

    res = {
        "labellers": LABELLERS,
        "counts": {w: dict(Counter(labels[w].values())) for w in LABELLERS},
        "fleiss_kappa": fleiss(table),
        "unanimous": sum(1 for t in table if max(t.values()) == 6),
        "ties": [{"group": g, "votes": {w: labels[w][g] for w in LABELLERS}, "founder": broken.get(g)} for g in ties],
        "high_pooled_patterns": prec(high),
        "high_pooled_findings": prec(high, weight=True),
        "high_server_averaged": sum(ps) / len(ps) if ps else None,
        "high_per_server": per_server,
        "by_rule_detail": {"%s|%s|%s" % k: prec(v) for k, v in sorted(by.items())},
        "record": record,
    }
    with open(out, "w") as f:
        json.dump(res, f, indent=1, sort_keys=True)
        f.write("\n")
    print(json.dumps({k: res[k] for k in ("counts", "fleiss_kappa", "unanimous", "ties",
                                          "high_pooled_patterns", "high_pooled_findings",
                                          "high_server_averaged", "by_rule_detail")}, indent=1))


def cli(argv):
    if argv[:1] == ["ties"]:
        if len(argv) != 3:
            sys.stderr.write(__doc__)
            return 2
        for r in ties_rows(argv[1], argv[2]):
            print(json.dumps(r, ensure_ascii=False, sort_keys=True))
        return 0
    if len(argv) not in (3, 4):
        sys.stderr.write(__doc__)
        return 2
    main(*argv)
    return 0


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
