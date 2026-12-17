"""Tests for consensus.py (cli#21): the 4-of-6 label of record, and the count-free ties list (Addendum C)."""

import contextlib
import csv
import io
import json
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import consensus  # noqa: E402

TMP = tempfile.TemporaryDirectory(prefix="consensus-test-")
ROW = {"server": "c-01", "rule": "MCP02.schema.path-unbounded", "severity": "high", "detail": "no-pattern",
       "param": "path2", "tools": ["write_2"], "findings": 3, "tool_description": "Writes 12 files",
       "param_schema": {"type": "string", "maxLength": 300}, "annotations": None}


def setup(votes):
    """votes: {group: [six labels in LABELLERS order]} -> (labellers dir, input path)."""
    d = tempfile.mkdtemp(dir=TMP.name)
    inp = os.path.join(d, "input.jsonl")
    with open(inp, "w") as f:
        for g in votes:
            f.write(json.dumps(dict(ROW, group=g)) + "\n")
    for i, who in enumerate(consensus.LABELLERS):
        os.makedirs(os.path.join(d, who))
        with open(os.path.join(d, who, "labels.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["group", "label", "reason"])
            for g, ls in votes.items():
                w.writerow([g, ls[i], "r"])
    return d, inp


VOTES = {"g4": ["tp"] * 4 + ["fp"] * 2, "g33": ["tp"] * 3 + ["fp"] * 3, "g321": ["tp"] * 3 + ["fp"] * 2 + ["unsure"],
         "g222": ["tp", "tp", "fp", "fp", "unsure", "unsure"], "g6": ["fp"] * 6}


class Record(unittest.TestCase):
    def test_four_of_six_or_a_tie(self):
        d, inp = setup(VOTES)
        out = os.path.join(d, "c.json")
        with contextlib.redirect_stdout(io.StringIO()):
            consensus.main(d, inp, out)
        with open(out) as f:
            c = json.load(f)
        self.assertEqual(c["record"], {"g4": "tp", "g6": "fp"})
        self.assertEqual(sorted(t["group"] for t in c["ties"]), ["g222", "g321", "g33"])


class Ties(unittest.TestCase):
    def run_ties(self, votes):
        d, inp = setup(votes)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(consensus.cli(["ties", d, inp]), 0)
        return buf.getvalue()

    def test_tied_rows_only_with_no_counts_or_votes(self):
        text = self.run_ties(VOTES)
        rows = [json.loads(ln) for ln in text.splitlines()]
        self.assertEqual(sorted(r["group"] for r in rows), ["g222", "g321", "g33"])
        for r in rows:
            for k in ("findings", "votes", "n", "tp", "p", "counts", "label"):
                self.assertNotIn(k, r)
            self.assertEqual(r["param_schema"], ROW["param_schema"])  # the input row itself is kept
        self.assertNotRegex(text, r"%|precision|kappa")

    def test_rows_in_input_order_not_vote_order(self):
        text = self.run_ties({"b": ["tp"] * 3 + ["fp"] * 3, "a": ["tp", "tp", "fp", "fp", "unsure", "unsure"]})
        self.assertEqual([json.loads(ln)["group"] for ln in text.splitlines()], ["b", "a"])

    def test_bad_usage(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(consensus.cli(["ties"]), 2)
            self.assertEqual(consensus.cli(["ties", "a", "b", "c"]), 2)


if __name__ == "__main__":
    unittest.main()
