"""Tests for labellers/run-labellers.sh (cli#21 Addendum C), with agy, cursor-agent and codex stubbed."""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "labellers", "run-labellers.sh")
TMP = tempfile.TemporaryDirectory(prefix="labellers-test-")
# Each stub writes labels.csv with $STUB_ROWS rows in its working folder and logs its arguments.
STUB = """#!/bin/sh
echo "$(basename "$0") $*" >> "$STUB_LOG"
{ echo group,label,reason; i=0; while [ $i -lt "$STUB_ROWS" ]; do echo "g$i,tp,r"; i=$((i+1)); done; } > labels.csv
echo done
"""


class RunLabellers(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(dir=TMP.name)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        for name in ("agy", "cursor-agent", "codex"):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(STUB)
            os.chmod(p, 0o755)
        self.root = os.path.join(self.d, "labellers")
        for who in ("gemini", "grok", "codex"):
            os.makedirs(os.path.join(self.root, who))
            with open(os.path.join(self.root, who, "INSTRUCTIONS.md"), "w") as f:
                f.write("Label all 3 patterns.\n")
            with open(os.path.join(self.root, who, "input.jsonl"), "w") as f:
                f.write("{}\n{}\n{}\n")
        self.log = os.path.join(self.d, "calls.log")

    def run_(self, *args, rows=3, env=None):
        e = {"PATH": self.bin + os.pathsep + "/usr/bin:/bin", "HOME": self.d, "TMPDIR": self.d,
             "STUB_ROWS": str(rows), "STUB_LOG": self.log, "GEMINI_MODEL": "gemini-x", "CODEX_MODEL": "gpt-x"}
        e.update(env or {})
        return subprocess.run(["bash", SCRIPT, self.root] + list(args), capture_output=True, text=True, env=e,
                              cwd=self.d)  # a stub run outside its work folder writes here, not in the repo

    def read(self, who, name):
        with open(os.path.join(self.root, who, name)) as f:
            return f.read()

    def test_all_three_record_their_model_and_gemini_runs_through_agy(self):
        p = self.run_("3")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.read("gemini", "model.txt"), "agy model: gemini-x\n")
        self.assertEqual(self.read("codex", "model.txt"), "codex model: gpt-x\n")
        self.assertTrue(self.read("grok", "model.txt").startswith("cursor-agent model: "))
        with open(self.log) as f:
            calls = f.read()
        agy = next(ln for ln in calls.splitlines() if ln.startswith("agy "))
        words = agy.split(" ")
        self.assertLess(words.index("--model"), words.index("-p"))  # -p takes the prompt as its value
        self.assertTrue(agy.split(" -p ", 1)[1].startswith("Read INSTRUCTIONS.md"), agy)
        self.assertEqual(words[words.index("--model") + 1], "gemini-x")
        self.assertIn("codex exec", calls)
        self.assertIn("-m gpt-x", calls)
        self.assertEqual(calls.count("cursor-agent"), 1)  # grok only; gemini no longer goes through cursor-agent

    def test_wrong_row_count_fails(self):
        p = self.run_("4", "gemini")
        self.assertEqual(p.returncode, 1)
        self.assertIn("3 rows (want 4)", p.stdout + p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "gemini", "labels.csv")))  # a rerun is not blocked
        self.assertTrue(os.path.exists(os.path.join(self.root, "gemini", "labels.csv.wrong-count")))

    def test_bad_count_argument_refused(self):
        for bad in ("", "x", "0", "-3", "3; rm -rf /"):
            p = self.run_(bad, "gemini")
            self.assertEqual(p.returncode, 2, bad)
            self.assertFalse(os.path.exists(os.path.join(self.root, "gemini", "labels.csv")))

    def test_models_required(self):
        p = self.run_("3", "gemini", env={"GEMINI_MODEL": ""})
        self.assertEqual(p.returncode, 2)
        p = self.run_("3", "codex", env={"CODEX_MODEL": ""})
        self.assertEqual(p.returncode, 2)

    def test_unrendered_template_refused(self):
        with open(os.path.join(self.root, "gemini", "INSTRUCTIONS.md"), "w") as f:
            f.write("on {{SERVERS}} servers\n")
        p = self.run_("3", "gemini")
        self.assertEqual(p.returncode, 1)
        self.assertIn("template", p.stderr)

    def test_existing_labels_never_overwritten(self):
        with open(os.path.join(self.root, "gemini", "labels.csv"), "w") as f:
            f.write("keep\n")
        p = self.run_("3", "gemini")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(self.read("gemini", "labels.csv"), "keep\n")


class Template(unittest.TestCase):
    def test_only_the_permitted_changes(self):
        with open(os.path.join(HERE, "labellers", "INSTRUCTIONS.md.tmpl")) as f:
            t = f.read()
        self.assertEqual(t.count("{{SERVERS}}"), 1)
        self.assertEqual(t.count("{{PATTERNS}}"), 2)
        self.assertIn("detail `file-name`", t)
        # Addendum D (cli#21, decision 3, 2026-12-09): the in-document address line, verbatim and
        # unattributed (no "founder ruling" authority cue).
        self.assertIn("A parameter that, by its schema and description, addresses only an element inside a document or "
                      "the app's memory (a scene node, a layer, a DOM node, a JSON key), and is never opened as a file, "
                      "directory or archive member, is `fp`.", " ".join(t.split()))
        self.assertNotIn("founder ruling", t)
        self.assertNotRegex(t, r"\b(15|94)\b")


if __name__ == "__main__":
    unittest.main()
