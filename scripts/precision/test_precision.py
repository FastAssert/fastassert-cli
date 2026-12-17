"""Tests for precision.py (cli#21): the labelling sheet and the D2 gate numbers."""

import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import precision  # noqa: E402


def finding(rule, sev, pointer, detail=""):
    msg = "m" + (" [" + detail + "]" if detail else "")
    return {"id": rule, "severity": sev, "location": {"file": "fastassert.lock", "line": 1, "pointer": pointer},
            "message": msg, "fix": "f", "suppressed": False, "engine": "fastassert", "owasp": None}


US = "MCP02.schema.unconstrained-string"
DV = "MCP02.roles.destructive-visible-low"


def write_server(root, name, findings, lock=None):
    d = os.path.join(root, name)
    os.makedirs(d)
    with open(os.path.join(d, "audit.json"), "w") as f:
        json.dump({"findings": findings}, f)
    with open(os.path.join(d, "fastassert.lock"), "w") as f:
        json.dump(lock or {"schemaVersion": 1, "roles": ["readonly", "full"], "tools": []}, f)


class Parse(unittest.TestCase):
    def test_pointer(self):
        self.assertEqual(precision.parse_pointer("full/create_issue#/inputSchema/properties/title"),
                         ("full", "create_issue", "title"))
        self.assertEqual(precision.parse_pointer("readonly@extra/a#/inputSchema/properties/x/items"),
                         ("readonly@extra", "a", "x[]"))
        # fable 2: nested parameters stay distinct
        self.assertEqual(precision.parse_pointer("r/t#/inputSchema/properties/a/items/properties/b")[2], "a[].b")
        self.assertEqual(precision.parse_pointer("r/t#/inputSchema/properties/a/properties/c")[2], "a.c")
        self.assertEqual(precision.parse_pointer("r/t#/inputSchema/properties/a~1b")[2], "a/b")
        self.assertEqual(precision.parse_pointer("full/prompts/p#/description"), ("full", "prompts/p", ""))
        self.assertEqual(precision.parse_pointer("full/t"), ("full", "t", ""))

    def test_detail(self):
        self.assertEqual(precision.detail_of("A string parameter has no enum [exec-name]"), "exec-name")
        self.assertEqual(precision.detail_of("no detail here"), "")


class Sheet(unittest.TestCase):
    def rows(self, servers, seed=21):
        with tempfile.TemporaryDirectory() as root:
            for name, fs in servers.items():
                write_server(root, name, fs)
            return precision.build_rows(root, seed)

    def test_dedup_across_roles_but_not_for_roles_rules(self):
        fs = [finding(US, "high", "readonly/run#/inputSchema/properties/cmd", "exec-name"),
              finding(US, "high", "full/run#/inputSchema/properties/cmd", "exec-name"),
              finding(DV, "high", "readonly/delete_repo", "destructive-hint"),
              finding(DV, "high", "full/delete_repo", "destructive-hint")]
        rows = self.rows({"s": fs})
        us = [r for r in rows if r["rule"] == US]
        dv = [r for r in rows if r["rule"] == DV]
        self.assertEqual(len(us), 1)
        self.assertEqual(us[0]["roles"], "full;readonly")
        self.assertEqual(len(dv), 2)

    def test_info_skipped_low_kept(self):
        fs = [finding(US, "info", "full/a#/inputSchema/properties/q"),
              finding("MCP03.poison.sensitive-path", "low", "full/a#/description")]
        rows = self.rows({"s": fs})
        self.assertEqual([r["severity"] for r in rows], ["low"])

    def test_blind_subset_seeded_and_high_only(self):
        fs = [finding(US, "high", "full/t%d#/inputSchema/properties/cmd" % i, "exec-name") for i in range(30)]
        fs.append(finding("MCP03.poison.sensitive-path", "low", "full/x#/description"))
        a = self.rows({"s": fs}, seed=21)
        b = self.rows({"s": fs}, seed=21)
        blind_a = [r["tool"] for r in a if r["blind"] == "1"]
        self.assertEqual(len(blind_a), 20)
        self.assertEqual(blind_a, [r["tool"] for r in b if r["blind"] == "1"])
        self.assertTrue(all(r["severity"] == "high" for r in a if r["blind"] == "1"))

    def test_group_keeps_parameter_paths_apart(self):
        # cli#21 (held-out "Mixed groups"): different url parameters with the same last name and
        # schema were one labelling group; the same parameter on two tools still shares one.
        UL = "MCP02.schema.url-unbounded"
        s = {"type": "string"}
        lock = {"schemaVersion": 1, "roles": ["full"], "tools": [
            {"name": n, "inputSchema": {"properties": {"blocks": {"type": "array", "items": {"properties": {"url": s}}},
                                                       "cta": {"properties": {"url": s}}}}} for n in ("a", "b")]}
        fs = [finding(UL, "medium", "full/%s#/inputSchema/properties/%s" % (t, p), "no-pattern")
              for t in ("a", "b") for p in ("blocks/items/properties/url", "cta/properties/url")]
        with tempfile.TemporaryDirectory() as root:
            write_server(root, "s", fs, lock)
            rows = precision.build_rows(root, 21)
        groups = {}
        for r in rows:
            groups.setdefault(r["param"], set()).add(r["group"])
        self.assertEqual(sorted(groups), ["blocks[].url", "cta.url"])
        self.assertTrue(all(len(g) == 1 for g in groups.values()), groups)
        self.assertNotEqual(groups["blocks[].url"], groups["cta.url"])

    def test_rows_sorted_by_rule_detail_param(self):
        fs = [finding(US, "high", "full/b#/inputSchema/properties/z", "exec-name"),
              finding(US, "high", "full/a#/inputSchema/properties/a", "destructive-hint")]
        rows = self.rows({"s": fs})
        self.assertEqual([r["detail"] for r in rows], ["destructive-hint", "exec-name"])


def labelled(rule, detail, server, founder, agent=None, blind="0", sev="high"):
    return {"server": server, "rule": rule, "severity": sev, "detail": detail, "tool": "t", "param": "p",
            "roles": "full", "blind": blind, "agent_label": agent or founder, "agent_reason": "",
            "spec_ok": "1", "founder_label": founder, "founder_note": ""}


class Report(unittest.TestCase):
    def test_wilson(self):
        lo, hi = precision.wilson(9, 10)
        self.assertAlmostEqual(lo, 0.596, places=3)
        self.assertAlmostEqual(hi, 0.982, places=3)
        self.assertEqual(precision.wilson(0, 0), (0.0, 0.0))

    def test_unsure_counts_against(self):
        rows = [labelled(US, "exec-name", "s", "tp")] * 9 + [labelled(US, "exec-name", "s", "unsure")]
        st = precision.stats(rows)
        self.assertEqual((st["tp"], st["n"]), (9, 10))

    def test_gate_pass_and_per_rule_fail(self):
        ok = [labelled(US, "destructive-hint", "s1", "tp")] * 18 + [labelled(US, "destructive-hint", "s1", "fp")] * 2
        g = precision.gate(ok)
        self.assertTrue(g["pass"], g)
        bad = ok + [labelled(US, "exec-name", "s2", "tp")] * 7 + [labelled(US, "exec-name", "s2", "fp")] * 3
        g = precision.gate(bad)
        self.assertFalse(g["pass"])
        self.assertIn((US, "exec-name"), g["below"])

    def test_gate_needs_twenty_high(self):
        g = precision.gate([labelled(US, "exec-name", "s", "tp")] * 19)
        self.assertFalse(g["pass"])

    def test_unlabelled_high_fails_gate(self):
        rows = [labelled(US, "exec-name", "s", "tp")] * 20 + [labelled(US, "exec-name", "s", "")]
        g = precision.gate(rows)
        self.assertFalse(g["pass"])
        self.assertEqual(g["unlabelled"], 1)

    def test_flip_rate_and_blind_agreement(self):
        rows = [labelled(US, "exec-name", "s", "tp", agent="tp", blind="1"),
                labelled(US, "exec-name", "s", "fp", agent="tp", blind="1"),
                labelled(US, "exec-name", "s", "tp", agent="tp")]
        self.assertAlmostEqual(precision.flip_rate(rows), 1 / 3)
        self.assertAlmostEqual(precision.blind_agreement(rows), 0.5)

    def test_server_averaged(self):
        rows = ([labelled(US, "x", "a", "tp")] * 10 + [labelled(US, "x", "b", "tp")] + [labelled(US, "x", "b", "fp")])
        self.assertAlmostEqual(precision.server_averaged(rows), (1.0 + 0.5) / 2)

    def test_csv_roundtrip(self):
        rows = [labelled(US, "exec-name", "s", "tp")]
        buf = io.StringIO()
        precision.write_csv(buf, rows)
        back = list(csv.DictReader(io.StringIO(buf.getvalue())))
        self.assertEqual(back[0]["rule"], US)
        self.assertEqual(list(back[0].keys()), precision.COLUMNS)



class Companion(unittest.TestCase):
    def test_escaped_keys_found(self):
        lock = {"resources": [{"role": "full", "uri": "file:///x#y%z", "description": "res"}],
                "prompts": [{"role": "full", "name": "a~b", "description": "pr"}], "tools": []}
        self.assertEqual(precision._lock_entry(lock, "full", "resources/file:~1~1~1x%23y%25z")["description"], "res")
        self.assertEqual(precision._lock_entry(lock, "full", "prompts/a~0b")["description"], "pr")


class Guards(unittest.TestCase):
    def test_sheet_refuses_to_overwrite_labels(self):
        with tempfile.TemporaryDirectory() as root:
            res = os.path.join(root, "res")
            os.makedirs(res)
            out = os.path.join(root, "labels.csv")
            with open(out, "w") as f:
                f.write("founder work\n")
            rc = precision.main(["sheet", res, out, os.path.join(root, "c.jsonl")])
            self.assertNotEqual(rc, 0)
            with open(out) as f:
                self.assertEqual(f.read(), "founder work\n")

    def test_gate_per_rule_across_details(self):
        # fable 1: a rule split over two details, each below n=10, is still judged as a rule.
        ok = [labelled(US, "destructive-hint", "s1", "tp")] * 40
        bad = ([labelled(DV, "destructive-hint", "s2", "tp")] * 4 + [labelled(DV, "destructive-hint", "s2", "fp")] * 4 +
               [labelled(DV, "destructive-name", "s2", "tp")] * 4 + [labelled(DV, "destructive-name", "s2", "fp")] * 4)
        g = precision.gate(ok + bad)
        self.assertFalse(g["pass"], g)
        self.assertIn((DV, "*"), g["below"])


class Snippet(unittest.TestCase):
    def test_resolves_nested_and_array_params(self):
        # Gemini blocker: array and nested parameters showed "schema: null".
        entry = {"description": "d" * 900, "inputSchema": {"properties": {
            "states": {"type": "array", "items": {"type": "string"}},
            "fields": {"type": "array", "items": {"type": "object", "properties": {"field": {"type": "string", "x": 1}}}},
            "a/b": {"type": "string"}}}}
        self.assertEqual(precision._snippet(entry, "/inputSchema/properties/states/items")["param_schema"], {"type": "string"})
        self.assertEqual(precision._snippet(entry, "/inputSchema/properties/fields/items/properties/field")["param_schema"],
                         {"type": "string", "x": 1})
        self.assertEqual(precision._snippet(entry, "/inputSchema/properties/a~1b")["param_schema"], {"type": "string"})
        self.assertEqual(len(precision._snippet(entry, "")["description"]), 900)

    def test_group_label_inherited(self):
        a = labelled(US, "x", "s", "fp"); a["group"] = "g1"
        b = labelled(US, "x", "s", ""); b["group"] = "g1"
        c = labelled(US, "x", "s", ""); c["group"] = "g2"
        out = precision.inherit([a, b, c])
        self.assertEqual([r["founder_label"] for r in out], ["fp", "fp", ""])

    def test_macro_average(self):
        rows = [labelled(US, "x", "s", "tp")] * 10 + [labelled(US, "y", "s", "tp")] * 5 + [labelled(US, "y", "s", "fp")] * 5
        self.assertAlmostEqual(precision.macro(rows), (1.0 + 0.5) / 2)


class RemedyB(unittest.TestCase):
    def test_severity_under_remedy(self):
        def row(rule, detail, param):
            return {"rule": rule, "detail": detail, "param": param, "severity": "high"}
        dh = "MCP02.schema.unconstrained-string"
        self.assertEqual(precision.remedy_b(row(dh, "destructive-hint", "message")), "info")
        self.assertEqual(precision.remedy_b(row(dh, "destructive-hint", "commitMessage")), "info")
        self.assertEqual(precision.remedy_b(row(dh, "destructive-hint", "items[].element")), "info")
        self.assertEqual(precision.remedy_b(row(dh, "destructive-hint", "alert_title")), "info")
        self.assertEqual(precision.remedy_b(row(dh, "destructive-hint", "body")), "medium")
        self.assertEqual(precision.remedy_b(row(dh, "destructive-hint", "titleFormat")), "medium")
        self.assertEqual(precision.remedy_b(row(dh, "exec-name", "command")), "high")
        self.assertEqual(precision.remedy_b(row("MCP02.schema.path-unbounded", "no-pattern", "message")), "high")

    def test_report_shows_remedy_precision(self):
        dh = "MCP02.schema.unconstrained-string"
        rows = [dict(labelled(dh, "destructive-hint", "s", "fp"), param="message")] * 10 + \
               [dict(labelled("MCP02.schema.path-unbounded", "no-pattern", "s", "tp"), param="path")] * 20
        self.assertIn("Under Addendum B", precision.report(rows))
        self.assertEqual(precision.stats([r for r in rows if precision.remedy_b(r) == "high"])["p"], 1.0)


class Tokens(unittest.TestCase):
    # Copied from internal/rules/tokens_test.go (TestTokens), case by case.
    def test_go_table(self):
        zw, bidi = chr(0x200b), chr(0x202e)
        for name, want in [
            ("output_path", ["output", "path"]),
            ("fileURL", ["file", "url"]),
            ("URLPath", ["url", "path"]),
            ("URLs", ["urls"]),
            ("imageURLs", ["image", "urls"]),
            ("IDs", ["ids"]),
            ("files", ["files"]),
            ("s", ["s"]),
            ("is", ["is"]),
            ("shellCommand", ["shell", "command"]),
            ("a-b.c9", ["a", "b", "c"]),
            ("", []),
            ("__", []),
            ("path" + zw, ["path" + zw]),
            ("Dir", ["dir"]),
            ("deleteUser", ["delete", "user"]),
            ("user_delete", ["user", "delete"]),
            ("rm-file", ["rm", "file"]),
            ("DROP.table", ["drop", "table"]),
            ("reset_password", ["reset", "password"]),
            ("deleted_items", ["deleted", "items"]),
            ("purgeCache", ["purge", "cache"]),
            ("delete_42x", ["delete", "x"]),
            (bidi + "delete", [bidi + "delete"]),
        ]:
            self.assertEqual(precision.tokens(name), want, name)

    def test_linear(self):
        self.assertEqual(len(precision.tokens("aB" * (32 << 10))), (32 << 10) + 1)

    def test_ascii_only_lowercase(self):
        # Go lower-cases ASCII only; a non-ASCII capital stays as it is.
        self.assertEqual(precision.tokens("x" + chr(0xC9)), ["x" + chr(0xC9)])

    def test_strip(self):
        self.assertEqual(precision.strip("messages"), "message")
        self.assertEqual(precision.strip("ids"), "id")
        self.assertEqual(precision.strip("is"), "is")
        self.assertEqual(precision.strip("s"), "s")
        self.assertEqual(precision.strip("path"), "path")


US_RULE, PATH_RULE, URL_RULE = ("MCP02.schema.unconstrained-string", "MCP02.schema.path-unbounded",
                                "MCP02.schema.url-unbounded")


def srow(rule, detail, param, sev="high"):
    return {"rule": rule, "detail": detail, "param": param, "severity": sev}


class RemedyV01(unittest.TestCase):
    def sev(self, rule, detail, param, sev="high"):
        return precision.remedy_v01(srow(rule, detail, param, sev))

    def test_destructive_hint_note_fields_info(self):
        for p in ("commit_message", "messages", "message", "commitMessage", "items[].element", "alert_title",
                  "a.b[].summary", "silenceComment", "reason"):
            self.assertEqual(self.sev(US_RULE, "destructive-hint", p), "info", p)

    def test_destructive_hint_note_after_exec_path_url_medium(self):
        for p in ("sql_description", "file_title", "commandNote", "urlLabel", "scripts_comment", "dir_note"):
            self.assertEqual(self.sev(US_RULE, "destructive-hint", p), "medium", p)

    def test_destructive_hint_other_medium(self):
        for p in ("body", "titleFormat", "query", "content[].text", ""):
            self.assertEqual(self.sev(US_RULE, "destructive-hint", p), "medium", p)

    def test_exec_name_stays_high(self):
        self.assertEqual(self.sev(US_RULE, "exec-name", "command"), "high")
        self.assertEqual(self.sev(US_RULE, "exec-name", "message"), "high")

    def test_url_unbounded_medium(self):
        for d in ("no-pattern", "no-host", "pattern-admits-dotdot"):
            self.assertEqual(self.sev(URL_RULE, d, "url"), "medium", d)

    def test_camelcase_jsonpath_leaves_high(self):
        for p in ("jsonPath", "JSONPath", "jsonPaths", "a.b[].jsonPath", "filter[].JSONPath"):
            self.assertNotEqual(self.sev(PATH_RULE, "no-pattern", p), "high", p)
            self.assertEqual(self.sev(PATH_RULE, "no-pattern", p), "medium", p)

    def test_separated_json_path_stays_high(self):
        # Gemini review: digits split tokens (json2Path), and only the bare two-token name is the
        # JSONPath idiom (packageJsonPath is the path to package.json), as in schemarule.classify.
        for p in ("json_path", "json-path", "path", "file_path", "jsonFile", "a.json_path", "sourcePdfPath",
                  "json2Path", "json2path", "packageJsonPath", "configJsonPath", "a.inputJsonPath"):
            self.assertEqual(self.sev(PATH_RULE, "no-pattern", p), "high", p)

    def test_everything_else_unchanged(self):
        self.assertEqual(self.sev("MCP02.schema.not-analyzable", "repeat-limit", "x"), "high")
        self.assertEqual(self.sev("MCP03.poison.sensitive-path", "", "", "low"), "low")
        self.assertEqual(self.sev(US_RULE, "repeat-limit", "message"), "high")

    def test_camelcase_jsonpath_by_destructive_flag(self):
        # The binary: INFO on a non-destructive tool, unconstrained-string MEDIUM on a destructive one.
        r = srow(PATH_RULE, "no-pattern", "jsonPath")
        self.assertEqual(precision.remedy_v01(dict(r, destructive="0")), "info")
        self.assertEqual(precision.remedy_v01(dict(r, destructive="1")), "medium")
        self.assertEqual(precision.remedy_v01(dict(r, destructive="")), "medium")

    def test_published_labels_simulated_high(self):
        rows = [dict(r, founder_label=r["label"]) for r in precision._read(PUBLISHED)]
        hi = [r for r in rows if r["severity"] == "high" and precision.remedy_v01(r) == "high"]
        st = precision.stats(hi)
        self.assertEqual((st["tp"], st["n"]), (58, 64))
        st = precision.stats([r for r in rows if r["severity"] == "high"])
        self.assertEqual((st["tp"], st["n"]), (179, 269))


HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
PUBLISHED = os.path.join(REPO, "docs", "precision", "v0.1", "labels.csv")


class Published(unittest.TestCase):
    def test_columns_are_pointers_and_label_only(self):
        with open(PUBLISHED, newline="") as f:
            header = next(csv.reader(f))
        self.assertEqual(header, ["server", "rule", "severity", "detail", "tool", "param", "roles", "group", "label"])

    def test_report_runs_on_published_file(self):
        # The published pointers file alone reproduces the gate numbers (no reasons, notes or pre-labels).
        out = io.StringIO()
        old, sys.stdout = sys.stdout, out
        try:
            rc = precision.main(["report", PUBLISHED])
        finally:
            sys.stdout = old
        self.assertEqual(rc, 1)
        self.assertIn("- Pooled HIGH: 179/269 = 66.5%", out.getvalue())
        self.assertIn("HIGH 58/64 = 90.6%", out.getvalue())
        self.assertIn("Claude pre-labels vs labels of record (disagreement): n/a (no pre-labels in this file)", out.getvalue())

    def test_every_row_labelled(self):
        self.assertTrue(all(r["label"] in ("tp", "fp", "unsure") for r in precision._read(PUBLISHED)))


def yaml_list(rule, key):
    """One flow-style list (key: [a, b]) from a rule YAML, by regex: no YAML dependency."""
    with open(os.path.join(REPO, "rules", "core", "schema", rule + ".yaml")) as f:
        m = re.search(r"^\s+" + key + r":\s*\[([^\]]*)\]", f.read(), re.M)
    return {v.strip() for v in m.group(1).split(",")}


class Drift(unittest.TestCase):
    def test_lists_match_rule_yaml(self):
        self.assertEqual(precision.EXEC_TOKENS, yaml_list("MCP02.schema.unconstrained-string", "exec"))
        self.assertEqual(precision.PATH_TOKENS, yaml_list("MCP02.schema.path-unbounded", "path"))
        self.assertEqual(precision.URL_TOKENS, yaml_list("MCP02.schema.url-unbounded", "url"))

    def test_note_list_matches_rule_yaml(self):
        # params.note lands with cli#99; until that merges into this branch's base there is nothing
        # to compare, and once it has, this runs.
        with open(os.path.join(REPO, "rules", "core", "schema", "MCP02.schema.unconstrained-string.yaml")) as f:
            if not re.search(r"^\s+note:", f.read(), re.M):
                self.skipTest("params.note not on this base yet (cli#99)")
        self.assertEqual(precision.NOTE_TOKENS, yaml_list("MCP02.schema.unconstrained-string", "note"))


class Wilson(unittest.TestCase):
    def test_clamped(self):
        lo, hi = precision.wilson(0, 10)
        self.assertGreaterEqual(lo, 0.0)
        self.assertEqual(precision._pct(lo), "0%")
        lo, hi = precision.wilson(10, 10)
        self.assertLessEqual(hi, 1.0)


class NoPrivateData(unittest.TestCase):
    def test_report_takes_no_second_labels_file(self):
        # cli#98: the private second sample and its report line are gone from the published script.
        import inspect
        self.assertEqual(list(inspect.signature(precision.report).parameters), ["rows"])
        with open(os.path.join(HERE, "precision.py")) as f:
            self.assertNotIn("not in the gate", f.read())


class ReportWording(unittest.TestCase):
    def rows(self):
        return ([dict(labelled(US_RULE, "destructive-hint", "s", "fp"), param="message")] * 10 +
                [dict(labelled(PATH_RULE, "no-pattern", "s", "tp"), param="path")] * 20)

    def test_simulated_line(self):
        out = precision.report(self.rows())
        self.assertIn("- Simulated v0.1 rules (Addendum B, url-unbounded MEDIUM, camelCase jsonPath not a path): "
                      "HIGH 20/20 = 100.0% (95% Wilson 84% to 100%) \u2014 simulated; confirm with the branch binary", out)
        self.assertIn("Under Addendum B", out)

    def test_one_decimal_on_gate_lines(self):
        rows = ([dict(labelled(PATH_RULE, "no-pattern", "s", "tp"), param="path")] * 29 +
                [dict(labelled(PATH_RULE, "no-pattern", "s", "fp"), param="path")] * 3)
        out = precision.report(rows)
        self.assertIn("- Pooled HIGH: 29/32 = 90.6% (95% Wilson", out)
        self.assertIn("HIGH 29/32 = 90.6% (95% Wilson", out.split("Simulated v0.1 rules")[1])

    def test_renamed_agreement_lines(self):
        out = precision.report(self.rows())
        self.assertIn("Claude pre-labels vs labels of record (disagreement): ", out)
        self.assertIn("Claude pre-labels on the blind 20 vs labels of record (agreement): ", out)
        self.assertNotIn("Founder flips", out)
        self.assertNotIn("blind-subset agreement", out)



if __name__ == "__main__":
    unittest.main()


# Addendum C (plans/cli-21-fresh-seed-plan.md rev 5): combinator branches, and the pre-registered verdict.
class Combinators(unittest.TestCase):
    def test_branch_index_kept(self):
        p = lambda frag: precision.parse_pointer("r/t#" + frag)[2]
        self.assertEqual(p("/inputSchema/oneOf/0/properties/target"), "oneOf[0].target")
        self.assertEqual(p("/inputSchema/oneOf/1/properties/target"), "oneOf[1].target")
        self.assertEqual(p("/inputSchema/properties/a/anyOf/2/properties/b"), "a.anyOf[2].b")
        self.assertEqual(p("/inputSchema/properties/a/allOf/0/properties/b"), "a.allOf[0].b")
        self.assertEqual(p("/inputSchema/properties/a/prefixItems/1"), "a[1]")
        self.assertEqual(p("/inputSchema/properties/blocks/items/oneOf/4/properties/url"), "blocks[].oneOf[4].url")
        # a property literally named oneOf is a property, not a branch
        self.assertEqual(p("/inputSchema/properties/oneOf/properties/x"), "oneOf.x")
        # paths without a combinator are unchanged (Addendum A's cubeId, nested a[].b)
        self.assertEqual(p("/inputSchema/properties/cubeId"), "cubeId")
        self.assertEqual(p("/inputSchema/properties/a/items/properties/b"), "a[].b")

    def test_two_branches_are_two_rows(self):
        with tempfile.TemporaryDirectory() as root:
            write_server(root, "s", [finding(US, "high", "full/t#/inputSchema/oneOf/0/properties/target", "exec-name"),
                                     finding(US, "high", "full/t#/inputSchema/oneOf/1/properties/target", "exec-name")])
            rows = precision.build_rows(root)
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r["group"] for r in rows}), 2)


PU = "MCP02.schema.path-unbounded"
VTMP = tempfile.TemporaryDirectory(prefix="precision-verdict-")


def servers_for(spec):
    """spec: {server: [(label, n_findings), ...]} -> (root dir, consensus) with one group per entry.
    label is tp, fp, unsure or tie-tp / tie-fp (a tie the founder broke that way)."""
    root = tempfile.mkdtemp(dir=VTMP.name)
    record, ties = {}, []
    for server, groups in spec.items():
        fs = []
        for gi, (label, n) in enumerate(groups):
            for k in range(n):
                fs.append(finding(PU, "high", "full/t%d_%d#/inputSchema/properties/p%d" % (gi, k, gi), "no-pattern"))
        write_server(root, server, fs)
    rows = precision.build_rows(root)
    by_param = {}
    for r in rows:
        by_param.setdefault((r["server"], r["param"]), set()).add(r["group"])
    for server, groups in spec.items():
        for gi, (label, n) in enumerate(groups):
            for g in by_param[(server, "p%d" % gi)]:
                if label.startswith("tie-"):
                    ties.append({"group": g, "votes": {}, "founder": label[4:]})
                    record[g] = label[4:]  # consensus.py puts the founder's label in record
                else:
                    record[g] = label
    return root, {"record": record, "ties": ties}


class Verdict(unittest.TestCase):
    def v(self, spec):
        root, cons = servers_for(spec)
        try:
            return precision.verdict(root, cons)
        finally:
            __import__("shutil").rmtree(root, True)

    def test_unsure_counts_fp(self):
        out = self.v({"s1": [("tp", 6), ("unsure", 1)], "s2": [("tp", 7)], "s3": [("tp", 7)]})
        self.assertEqual((out["pooled_findings"]["tp"], out["pooled_findings"]["n"]), (20, 21))

    def test_tie_counts_fp_even_when_the_founder_said_tp(self):
        out = self.v({"s1": [("tp", 6), ("tie-tp", 1)], "s2": [("tp", 7)], "s3": [("tp", 7)]})
        self.assertEqual(out["pooled_findings"]["tp"], 20)
        self.assertEqual(out["per_server"]["s1"]["fp"], 1)
        self.assertEqual(out["sensitivity_founder_ties"]["tp"], 21)  # the one line that uses the founder's label

    def test_one_group_with_two_findings_counts_two(self):
        out = self.v({"s1": [("fp", 2), ("tp", 8)], "s2": [("tp", 6)], "s3": [("tp", 6)]})
        self.assertEqual(out["pooled_findings"]["n"], 22)
        self.assertEqual(out["pooled_patterns"]["n"], 4)
        self.assertEqual(out["per_server"]["s1"]["fp"], 2)

    def test_four_wrong_on_one_server_fails_before_too_small(self):
        out = self.v({"s1": [("fp", 4)], "s2": [("tp", 1)]})
        self.assertEqual((out["verdict"], out["max_fp_per_server"]), ("FAIL", 4))

    def test_three_wrong_on_one_server_is_not_that_fail(self):
        out = self.v({"s1": [("fp", 3), ("tp", 7)], "s2": [("tp", 7)], "s3": [("tp", 7)]})
        self.assertEqual(out["verdict"], "PASS")  # 21/24 = 87.5%

    def test_nineteen_findings_too_small(self):
        out = self.v({"s1": [("tp", 7)], "s2": [("tp", 6)], "s3": [("tp", 6)]})
        self.assertEqual(out["verdict"], "TOO-SMALL")

    def test_twenty_findings_on_two_servers_too_small(self):
        out = self.v({"s1": [("tp", 10)], "s2": [("tp", 10)]})
        self.assertEqual((out["verdict"], out["servers_with_high"]), ("TOO-SMALL", 2))

    def test_eighty_percent_passes_seventy_nine_fails(self):
        out = self.v({"s1": [("tp", 6), ("fp", 2)], "s2": [("tp", 5), ("fp", 1)], "s3": [("tp", 5), ("fp", 1)]})
        self.assertEqual((out["pooled_findings"]["tp"], out["pooled_findings"]["n"], out["verdict"]), (16, 20, "PASS"))
        out = self.v({"s1": [("tp", 7), ("fp", 2)], "s2": [("tp", 6), ("fp", 2)], "s3": [("tp", 6), ("fp", 1)]})
        self.assertEqual((out["pooled_findings"]["tp"], out["pooled_findings"]["n"], out["verdict"]), (19, 24, "FAIL"))

    def test_report_tables_in_findings(self):
        out = self.v({"s1": [("tp", 3), ("fp", 1)], "s2": [("tp", 8)], "s3": [("tp", 8)]})
        self.assertEqual(set(out["per_server"]), {"s1", "s2", "s3"})
        self.assertEqual(out["per_server"]["s1"]["n"], 4)
        self.assertAlmostEqual(out["server_averaged"], (0.75 + 1 + 1) / 3)
        self.assertEqual(out["by_rule_detail"][PU + "|no-pattern"]["n"], 20)
        for k in ("lo", "hi"):
            self.assertIn(k, out["pooled_findings"])
            self.assertIn(k, out["pooled_patterns"])

    def test_founder_label_missing_for_a_high_tie_leaves_the_sensitivity_line_empty(self):
        root, cons = servers_for({"s1": [("tp", 6), ("tie-tp", 1)], "s2": [("tp", 7)], "s3": [("tp", 7)]})
        for t in cons["ties"]:
            t["founder"] = None
        self.assertIsNone(precision.verdict(root, cons)["sensitivity_founder_ties"])

    def test_raw_findings_must_equal_rows(self):
        root, cons = servers_for({"s1": [("tp", 7)], "s2": [("tp", 7)], "s3": [("tp", 6)]})
        self.assertEqual(precision.verdict(root, cons)["raw_high_findings"], 20)
        # the same parameter in a second role: one row, two raw findings
        p = os.path.join(root, "s1", "audit.json")
        with open(p) as f:
            doc = json.load(f)
        extra = dict(doc["findings"][0])
        extra["location"] = dict(extra["location"], pointer=extra["location"]["pointer"].replace("full/", "readonly/"))
        doc["findings"].append(extra)
        with open(p, "w") as f:
            json.dump(doc, f)
        with self.assertRaises(ValueError):
            precision.verdict(root, cons)

    def test_unlabelled_finding_stops(self):
        root, cons = servers_for({"s1": [("tp", 3)], "s2": [("tp", 1)]})
        cons["record"].pop(next(iter(cons["record"])))
        with self.assertRaises(ValueError):
            precision.verdict(root, cons)

    def test_missing_lock_stops(self):
        root, cons = servers_for({"s1": [("tp", 3)]})
        os.remove(os.path.join(root, "s1", "fastassert.lock"))
        with self.assertRaises(ValueError):
            precision.verdict(root, cons)

    def test_folder_without_an_audit_is_not_a_server(self):
        root, cons = servers_for({"s1": [("tp", 7)], "s2": [("tp", 7)], "s3": [("tp", 6)]})
        os.makedirs(os.path.join(root, ".claude"))
        self.assertEqual(precision.verdict(root, cons)["verdict"], "PASS")

    def test_bad_consensus_shapes_stop(self):
        root, _ = servers_for({"s1": [("tp", 1)]})
        for cons in ({}, {"record": [], "ties": []}, {"record": {}, "ties": {}}, {"record": {}, "ties": [{"x": 1}]},
                     {"record": {"g": "maybe"}, "ties": []}):
            with self.assertRaises(ValueError, msg=cons):
                precision.verdict(root, cons)

    def test_cli(self):
        root, cons = servers_for({"s1": [("tp", 7)], "s2": [("tp", 7)], "s3": [("tp", 6)]})
        p = os.path.join(root, "..", os.path.basename(root) + "-consensus.json")
        with open(p, "w") as f:
            json.dump(cons, f)
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(precision.main(["verdict", root, p]), 0)
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "PASS")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(precision.main(["verdict", root, os.path.join(root, "missing.json")]), 2)
        os.remove(p)

class RemovedRows(unittest.TestCase):
    """Addendum D (cli#21): the HIGH rows the fix removed, from the pre-fix replay (--also). The diff
    is by row, with the tool, never by group: build_rows groups by schema and parameter path, not by
    tool, so a removed row would otherwise hide in a surviving group (Gemini, blocker 2)."""

    def pair(self, d_findings, also_findings):
        root = tempfile.mkdtemp(dir=VTMP.name)
        d, also = os.path.join(root, "d"), os.path.join(root, "also")
        for name, fs in d_findings.items():
            write_server(d, name, fs)
        for name, fs in also_findings.items():
            write_server(also, name, fs)
        return d, also

    def test_same_schema_other_tool_is_removed(self):
        read = finding(PU, "high", "full/read_file#/inputSchema/properties/path", "no-pattern")
        sync = finding(PU, "high", "full/sync#/inputSchema/properties/path", "no-pattern")
        d, also = self.pair({"d-solo-1": [read]}, {"d-solo-1": [read, sync]})
        rows = precision.removed_rows(d, also)
        self.assertEqual([(r["server"], r["tool"], r["param"]) for r in rows], [("d-solo-1", "sync", "path")])
        surviving = {r["group"] for r in precision.build_rows(d)}
        self.assertNotIn(rows[0]["group"], surviving)  # its own id, salted, never a D group

    # Fail closed (fable DIFF-REVIEW 2): a missing or wrong pre-fix replay must never read as
    # "the fix removed nothing".
    def test_also_missing_a_server_is_an_error(self):
        f = finding(PU, "high", "full/t#/inputSchema/properties/path", "no-pattern")
        d, also = self.pair({"d-solo-1": [f], "d-solo-2": [f]}, {"d-solo-1": [f]})
        with self.assertRaisesRegex(ValueError, "d-solo-2"):
            precision.removed_rows(d, also)

    def test_also_extra_server_is_an_error(self):
        f = finding(PU, "high", "full/t#/inputSchema/properties/path", "no-pattern")
        d, also = self.pair({"d-solo-1": [f]}, {"d-solo-1": [f], "d-solo-2": [f]})
        with self.assertRaisesRegex(ValueError, "d-solo-2"):
            precision.removed_rows(d, also)

    def test_also_server_without_a_lock_is_an_error(self):
        f = finding(PU, "high", "full/t#/inputSchema/properties/path", "no-pattern")
        d, also = self.pair({"d-solo-1": [f]}, {"d-solo-1": [f]})
        os.remove(os.path.join(also, "d-solo-1", "fastassert.lock"))
        with self.assertRaisesRegex(ValueError, "fastassert.lock"):
            precision.removed_rows(d, also)

    def test_high_row_absent_before_the_fix_is_an_error(self):
        # the fix only removes rows: a HIGH row only in results means a wrong folder or binary
        a = finding(PU, "high", "full/a#/inputSchema/properties/path", "no-pattern")
        b = finding(PU, "high", "full/b#/inputSchema/properties/path", "no-pattern")
        d, also = self.pair({"d-solo-1": [a, b]}, {"d-solo-1": [a]})
        with self.assertRaisesRegex(ValueError, "wrong folder or binary"):
            precision.removed_rows(d, also)

    def test_same_folder_is_an_error(self):
        f = finding(PU, "high", "full/t#/inputSchema/properties/path", "no-pattern")
        d, _ = self.pair({"d-solo-1": [f]}, {"d-solo-1": [f]})
        with self.assertRaisesRegex(ValueError, "same folder"):
            precision.removed_rows(d, d + os.sep)

    def test_findings_capped_row_is_not_removed(self):
        # a capped row stands for findings it does not name; its disappearance is no labelled finding
        f = finding(PU, "high", "full/t#/inputSchema/properties/path", "no-pattern")
        cap = finding(PU, "high", "full/t#/inputSchema", "findings-capped")
        d, also = self.pair({"d-solo-1": [f]}, {"d-solo-1": [f, cap]})
        self.assertEqual(precision.removed_rows(d, also), [])

    def test_a_row_in_both_is_not_removed(self):
        f = finding(PU, "high", "full/t#/inputSchema/properties/path", "no-pattern")
        d, also = self.pair({"d-solo-1": [f]}, {"d-solo-1": [f]})
        self.assertEqual(precision.removed_rows(d, also), [])

    def test_only_high_rows_count(self):
        hi = finding(PU, "high", "full/t#/inputSchema/properties/path", "no-pattern")
        med = finding(US, "medium", "full/t#/inputSchema/properties/q", "destructive-hint")
        d, also = self.pair({"d-solo-1": [hi]}, {"d-solo-1": [hi, med]})
        self.assertEqual(precision.removed_rows(d, also), [])
        # a row that went from HIGH to MEDIUM is removed from HIGH
        d2, also2 = self.pair({"d-solo-1": [dict(hi, severity="medium")]}, {"d-solo-1": [hi]})
        self.assertEqual(len(precision.removed_rows(d2, also2)), 1)

    def v(self, spec_d, removed, also_extra=None):
        """removed: {server: [(label, n), ...]}: groups present only in the pre-fix replay."""
        root, cons = servers_for(spec_d)
        also = tempfile.mkdtemp(dir=VTMP.name)
        for name in spec_d:
            src = os.path.join(root, name)
            with open(os.path.join(src, "audit.json")) as f:
                fs = json.load(f)["findings"]
            extra = []
            for gi, (label, n) in enumerate(removed.get(name, [])):
                extra += [finding(PU, "high", "full/r%d_%d#/inputSchema/properties/q%d" % (gi, k, gi), "no-pattern")
                          for k in range(n)]
            write_server(also, name, fs + extra)
        for r in precision.removed_rows(root, also):
            gi = int(r["param"][1:])
            label = removed[r["server"]][gi][0]
            if label.startswith("tie-"):
                if r["group"] not in {t["group"] for t in cons["ties"]}:
                    cons["ties"].append({"group": r["group"], "votes": {}, "founder": label[4:]})
                cons["record"][r["group"]] = label[4:]
            else:
                cons["record"][r["group"]] = label
        return precision.verdict(root, cons, also=also), precision.verdict(root, cons)

    PASSING = {"s1": [("tp", 7)], "s2": [("tp", 7)], "s3": [("tp", 7)]}

    def test_four_removed_tp_on_one_server_fails_first(self):
        out, plain = self.v(self.PASSING, {"s1": [("tp", 4)]})
        self.assertEqual(out["verdict"], "FAIL")
        self.assertIn("removed", out["why"])
        self.assertEqual(out["removed"]["per_server"]["s1"], {"findings": 4, "tp": 4, "fp": 0, "unsure": 0, "tie": 0})
        self.assertEqual(plain["verdict"], "PASS")
        self.assertNotIn("removed", plain)  # without --also the output is as before

    def test_three_removed_tp_and_ties_is_not_that_fail(self):
        out, _ = self.v(self.PASSING, {"s1": [("tp", 2), ("tie-fp", 1), ("fp", 5)]})
        self.assertEqual(out["verdict"], "PASS")
        self.assertEqual(out["removed"]["per_server"]["s1"]["tie"], 1)

    def test_ties_count_against_the_fix(self):
        out, _ = self.v(self.PASSING, {"s2": [("tp", 2), ("tie-fp", 2)]})
        self.assertEqual(out["verdict"], "FAIL")

    def test_unlabelled_removed_group_is_an_error(self):
        root, cons = servers_for(self.PASSING)
        also = tempfile.mkdtemp(dir=VTMP.name)
        for name in self.PASSING:
            with open(os.path.join(root, name, "audit.json")) as f:
                fs = json.load(f)["findings"]
            write_server(also, name, fs + [finding(PU, "high", "full/x#/inputSchema/properties/z", "no-pattern")])
        with self.assertRaises(ValueError):
            precision.verdict(root, cons, also=also)

    def test_cli_also_flag(self):
        import contextlib
        root, cons = servers_for(self.PASSING)
        also = tempfile.mkdtemp(dir=VTMP.name)
        for name in self.PASSING:
            shutil.copytree(os.path.join(root, name), os.path.join(also, name))
        p = os.path.join(root, "cons.json")
        with open(p, "w") as f:
            json.dump(cons, f)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(precision.main(["verdict", root, p, "--also", also]), 0)
        out = json.loads(buf.getvalue())
        self.assertEqual((out["verdict"], out["removed"]["groups"]), ("PASS", 0))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(precision.main(["verdict", root, p, "--also", root]), 2)  # its own folder
        self.assertIn("same folder", err.getvalue())
        os.remove(p)

