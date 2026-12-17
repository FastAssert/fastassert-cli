"""Tests for harness.py (cli#21): server-list validation and the generated run files."""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness  # noqa: E402
# Every temp dir lives under one root that is removed at exit (Gemini review: no leaked dirs).
TMP = tempfile.TemporaryDirectory(prefix="precision-test-")

GOOD = {
    "name": "demo", "spdx": "MIT", "source_commit": "a" * 40,
    "install": {"kind": "npm", "package": "@demo/mcp", "version": "1.2.3"},
    "bin": ["demo-mcp"], "env": {"DEMO_TOKEN": "dummy-not-a-secret"},
    "roles": {"readonly": ["--read-only"], "full": []},
    "expected_min_tools": {"readonly": 3, "full": 5},
}


def with_(**kw):
    s = json.loads(json.dumps(GOOD))
    s.update(kw)
    return s


class Validate(unittest.TestCase):
    def test_good(self):
        self.assertEqual(harness.validate([GOOD]), [])

    def test_missing_pin_and_counts(self):
        bad = with_(install={"kind": "npm", "package": "@demo/mcp", "version": ""})
        del bad["expected_min_tools"]
        errs = harness.validate([bad])
        self.assertTrue(any("version" in e for e in errs), errs)
        self.assertTrue(any("expected_min_tools" in e for e in errs), errs)

    def test_floating_version_refused(self):
        for v in ("latest", "^1.2.3", "1.x", "*"):
            errs = harness.validate([with_(install={"kind": "npm", "package": "@demo/mcp", "version": v})])
            self.assertTrue(errs, v)

    def test_real_looking_credentials_refused(self):
        for v in ("ghp_" + "a1B2" * 9, "AKIA" + "ABCDEFGHIJKLMNOP", "sk_live_" + "x" * 24):
            errs = harness.validate([with_(env={"T": v})])
            self.assertTrue(any("credential" in e for e in errs), (v, errs))

    def test_role_counts_must_cover_roles(self):
        errs = harness.validate([with_(expected_min_tools={"readonly": 3})])
        self.assertTrue(any("full" in e for e in errs), errs)

    def test_duplicate_names(self):
        self.assertTrue(harness.validate([GOOD, GOOD]))

    def test_env_names_checked(self):
        # fable 8: env names reach launch.sh unquoted; reserved names would shadow the harness.
        # Gemini review: names that steer a loader, a runtime or the shell are refused here too,
        # not only when draw.py builds a record.
        for k in ("A B", "X;rm", "FA_ROLE", "DOCKER_HOST", "HOME", "1X", "LD_PRELOAD", "BASH_ENV", "NODE_OPTIONS",
                  "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "TMPDIR", "TMP", "TEMP", "PATH"):
            self.assertTrue(harness.validate([with_(env={k: "dummy"})]), k)

    def test_apt_names_checked(self):
        self.assertEqual(harness.validate([with_(apt=["git", "ca-certificates"])]), [])
        for bad in (["git;rm -rf /"], ["Git"], [""], "git"):
            self.assertTrue(harness.validate([with_(apt=bad)]), bad)

    def test_go_image_known(self):
        g = with_(install={"kind": "go", "package": "example.com/demo", "version": "v1.2.3", "go": "1.99"})
        self.assertTrue(harness.validate([g]))

    def test_more_than_names_real_roles(self):
        self.assertTrue(harness.validate([with_(more_than={"full": "nope"})]))


class Generate(unittest.TestCase):
    def test_apt_and_go_image(self):
        d = harness.dockerfile(with_(apt=["git"], install={"kind": "pypi", "package": "demo", "version": "1.2.3"}))
        self.assertIn("apt-get install -y --no-install-recommends git", d)
        g = harness.dockerfile(with_(install={"kind": "go", "package": "example.com/demo", "version": "v1.2.3", "go": "1.27"}))
        self.assertIn(harness.BASES["golang-1.27"], g)
        self.assertIn("GOTOOLCHAIN=local", g)

    def test_installs_are_date_bounded(self):
        # fable 6: transitive dependencies resolve no later than the pin date.
        self.assertIn("--before=2026-11-02", harness.dockerfile(GOOD, "2026-11-02"))
        py = harness.dockerfile(with_(install={"kind": "pypi", "package": "demo", "version": "1.2.3"}), "2026-11-02")
        self.assertIn("--exclude-newer 2026-11-02", py)
        self.assertIn("uv==0.13.6", py)

    def test_dockerfile_pins_base_and_package(self):
        df = harness.dockerfile(GOOD)
        self.assertIn("@sha256:", df)
        self.assertIn("@demo/mcp@1.2.3", df)
        self.assertIn("--ignore-scripts", df)
        for kind, want in (("pypi", "demo==1.2.3"), ("go", "example.com/demo@v1.2.3")):
            pkg = "example.com/demo" if kind == "go" else "demo"
            ver = "v1.2.3" if kind == "go" else "1.2.3"
            d = harness.dockerfile(with_(install={"kind": kind, "package": pkg, "version": ver}))
            self.assertIn(want, d)
            self.assertIn("@sha256:", d)

    def test_config_uses_role_tokens_not_flags(self):
        tokens = {"readonly": "fa-role-abc-readonly", "full": "fa-role-abc-full"}
        cfg = json.loads(harness.config_yaml(GOOD, tokens, "unix:///tmp/docker.sock"))
        self.assertEqual(cfg["roles"], ["readonly", "full"])
        re = cfg["ci"]["roleEnv"]
        self.assertEqual(re["readonly"]["FA_ROLE"], "fa-role-abc-readonly")
        self.assertEqual(re["full"]["DEMO_TOKEN"], "dummy-not-a-secret")
        self.assertEqual(re["full"]["DOCKER_HOST"], "unix:///tmp/docker.sock")
        self.assertNotIn("--read-only", json.dumps(cfg))

    def test_launch_script_is_locked_down(self):
        tokens = {"readonly": "fa-role-abc-readonly", "full": "fa-role-abc-full"}
        sh = harness.launch_sh(GOOD, tokens, "fa-prec-demo:test", "run1")
        for flag in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                     "--init", "-u 65534:65534", "--pids-limit 256", "--memory 1g", "--label fa-prec=run1", " -i ", "--rm"):
            self.assertIn(flag, sh)
        self.assertNotIn("-v ", sh)
        self.assertNotIn("--volume", sh)
        self.assertNotIn("docker.sock:", sh)
        self.assertIn("-e DEMO_TOKEN", sh)
        self.assertNotIn("-e DOCKER_HOST", sh)
        self.assertIn("fa-role-abc-readonly) set -- --read-only", sh)
        self.assertIn('exec docker run', sh)
        self.assertIn('demo-mcp "$@"', sh)

    def test_role_args_are_quoted(self):
        s = with_(roles={"x": ["--name", "a b;rm -rf /"]}, expected_min_tools={"x": 1})
        sh = harness.launch_sh(s, {"x": "fa-role-t-x"}, "img", "run1")
        self.assertIn("'a b;rm -rf /'", sh)

    def test_default_role_when_no_split(self):
        s = with_(roles={"default": []}, expected_min_tools={"default": 1})
        cfg = json.loads(harness.config_yaml(s, {"default": "fa-role-t-default"}, "unix:///x"))
        self.assertEqual(cfg["roles"], ["default"])


class Counts(unittest.TestCase):
    def test_shortfall(self):
        got = {"readonly": 2, "full": 9}
        self.assertEqual(harness.shortfalls(GOOD, got), ["readonly: 2 tools, expected at least 3"])
        self.assertEqual(harness.shortfalls(GOOD, {"readonly": 3, "full": 5}), [])

    def test_more_than(self):
        s = with_(expected_min_tools={"readonly": 1, "full": 1}, more_than={"full": "readonly"})
        self.assertIn("full (4) does not list more tools than readonly (4)", harness.shortfalls(s, {"readonly": 4, "full": 4}))
        self.assertEqual(harness.shortfalls(with_(expected_min_tools={"readonly": 1, "full": 1}), {"readonly": 4, "full": 4}), [])


class Sweep(unittest.TestCase):
    def test_docker_error_is_not_clean(self):
        # fable 5: a failing docker ps must not read as "no containers left".
        calls = []

        def fake(cmd, **kw):
            calls.append(cmd)
            raise harness.subprocess.CalledProcessError(1, cmd)
        orig = harness.subprocess.run
        harness.subprocess.run = fake
        try:
            self.assertTrue(harness._sweep("run1"))
        finally:
            harness.subprocess.run = orig

    def test_counts(self):
        with tempfile.TemporaryDirectory() as w:
            d = os.path.join(w, ".fastassert", "surface")
            os.makedirs(d)
            with open(os.path.join(d, "full.json"), "w") as f:
                json.dump({"role": "full", "tools": [{}, {}]}, f)
            self.assertEqual(harness._counts(w), {"full": 2})


class Main(unittest.TestCase):
    def test_unknown_server_name(self):
        self.assertEqual(harness.main(["run", "/bin/true", "/tmp/x", "no-such-server"]), 2)


class RealList(unittest.TestCase):
    def test_servers_json_is_valid(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "servers.json")) as f:
            self.assertEqual(harness.validate(json.load(f)["servers"]), [])


# Track 2b (Addendum A): every string that reaches a Dockerfile, a command or a path is checked
# with re.fullmatch on a pattern ending \Z, so a trailing newline, an embedded newline or a
# non-ASCII digit never passes.
HOSTILE = ["..", "a/../b", "a;b", "$(x)", "a`x`", "abc\n", "a\nb", "a" * 10240, "a\u00e9", "\u0661.\u0662",
           "-x", "--x", "", " a", "a b"]


def install(kind, pkg, ver="1.2.3"):
    return with_(install={"kind": kind, "package": pkg, "version": ver})


class ValidateHostile(unittest.TestCase):
    def assertRefused(self, s, why):
        self.assertTrue(harness.validate([s]), why)

    def test_npm_package(self):
        for ok in ("demo", "@demo/mcp", "@a.b/c_d-e.f", "x" * 214):
            self.assertEqual(harness.validate([install("npm", ok)]), [], ok)
        for bad in HOSTILE + ["@demo/a/b", "Demo", "@Demo/x", "@/x", "/x", "x/y", "x" * 215, "@demo/..", "@demo/", 7, None]:
            self.assertRefused(install("npm", bad), repr(bad))

    def test_pypi_package(self):
        for ok in ("demo", "mcp-server-git", "Demo.Pkg_2", "x" * 100):
            self.assertEqual(harness.validate([install("pypi", ok)]), [], ok)
        for bad in HOSTILE + ["x/y", "demo-", "_demo", "x" * 101, ["demo"]]:
            self.assertRefused(install("pypi", bad), repr(bad))

    def test_go_package(self):
        for ok in ("example.com/demo", "github.com/a/b-c/v2/cmd/d_e"):
            self.assertEqual(harness.validate([install("go", ok, "v1.2.3")]), [], ok)
        for bad in HOSTILE + ["example.com/../x", "/abs/path", "x" * 201, "example.com/a@v1"]:
            self.assertRefused(install("go", bad, "v1.2.3"), repr(bad))

    def test_version(self):
        for ok in ("1.2.3", "v2.0.3", "2026.10.28", "1"):
            self.assertEqual(harness.validate([install("npm", "demo", ok)]), [], ok)
        for bad in HOSTILE + ["1.2.3\n", "1." + "1" * 64, "1.2.3-beta", "1.2.3+x", 1.2]:
            self.assertRefused(install("npm", "demo", bad), repr(bad))

    def test_name(self):
        for ok in ("demo", "a-large-1", "desktop-commander", "a" * 63):
            self.assertEqual(harness.validate([with_(name=ok)]), [], ok)
        for bad in HOSTILE + ["Demo", "a_b", "a.b", "a" * 64, "io.github.x/y", 5]:
            self.assertRefused(with_(name=bad), repr(bad))

    def test_bin_command(self):
        for ok in (["demo-mcp"], ["mcp_server.git"], ["a" * 64]):
            self.assertEqual(harness.validate([with_(bin=ok)]), [], ok)
        for bad in HOSTILE + ["/usr/bin/x", "x/y", "a" * 65]:
            self.assertRefused(with_(bin=[bad]), repr(bad))
        for bad in ("demo-mcp", [], [5], None):
            self.assertRefused(with_(bin=bad), repr(bad))

    def test_bin_args(self):
        for ok in (["demo", "stdio"], ["demo", "--transport=stdio"], ["demo", "--read-only"], ["demo", "/tmp"],
                   ["demo", "--caps=vision,pdf"], ["demo", "--url=http://127.0.0.1:9/x"]):
            self.assertEqual(harness.validate([with_(bin=ok)]), [], ok)
        for bad in HOSTILE[1:] + ["--X", "--a=b c", "--a=$(x)", "--a=..", "--root=../etc", "-e", "/tmp/../etc"]:
            if bad in ("--x",):
                continue
            self.assertRefused(with_(bin=["demo", bad]), repr(bad))

    def test_env_name_fullmatch(self):
        for bad in ("A\n", "A\nB", "A" * 10240 + ";", "\u00c9", "-A", ""):
            self.assertRefused(with_(env={bad: "dummy"}), repr(bad))

    def test_apt_fullmatch(self):
        for bad in ("git\n", "git\nrm", "-git", "g\u00eft"):
            self.assertRefused(with_(apt=[bad]), repr(bad))

    def test_exact_fullmatch(self):
        self.assertFalse(harness.EXACT.fullmatch("1.2.3\n"))
        self.assertFalse(harness.EXACT.fullmatch("\u0661"))

    def test_spdx_and_commit_are_one_printable_line(self):
        for k in ("spdx", "source_commit"):
            for bad in ("MIT\nserver x", "a\x1b[31m", "x" * 10240, "\u00e9"):
                self.assertRefused(with_(**{k: bad}), (k, repr(bad)))


# Track 2b (Addendum A): --servers, the swap step and the labeller input. Docker is never run.
def rec(name):
    return with_(name=name, roles={"default": []}, expected_min_tools={"default": 1}, env={},
                 registry_name="io.github.x/" + name)


def draw_doc(n=10):
    return {"tiers": {t: [rec("a-%s-%d" % (t, i + 1)) for i in range(n)] for t in ("large", "small", "solo")}}


class ServersOption(unittest.TestCase):
    def write(self, doc):
        d = tempfile.mkdtemp(dir=TMP.name)
        p = os.path.join(d, "draw.json")
        with open(p, "w") as f:
            json.dump(doc, f)
        return p

    def test_draw_json_tiers_in_order(self):
        tiers = harness.load_tiers(self.write(draw_doc(2)))
        self.assertEqual(list(tiers), ["large", "small", "solo"])
        self.assertEqual([s["name"] for s in tiers["small"]], ["a-small-1", "a-small-2"])

    def test_servers_json_shape_is_one_tier(self):
        here = os.path.dirname(os.path.abspath(__file__))
        tiers = harness.load_tiers(os.path.join(here, "servers.json"))
        self.assertEqual(list(tiers), ["servers"])

    def test_check_with_servers(self):
        self.assertEqual(harness.main(["check", "--servers", self.write(draw_doc(2))]), 0)

    def test_invalid_tier_refused_before_any_build(self):
        doc = draw_doc(2)
        doc["tiers"]["solo"][1]["bin"] = ["x;rm -rf /"]
        calls = []
        orig = harness.subprocess.run
        harness.subprocess.run = lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(AssertionError("ran"))
        try:
            self.assertEqual(harness.main(["run", "/bin/true", tempfile.mkdtemp(dir=TMP.name), "--servers", self.write(doc)]), 1)
            self.assertEqual(harness.main(["swap", "/bin/true", tempfile.mkdtemp(dir=TMP.name), "--servers", self.write(doc)]), 1)
        finally:
            harness.subprocess.run = orig
        self.assertEqual(calls, [])

    def test_servers_path_is_not_a_server_name(self):
        p = self.write(draw_doc(1))
        self.assertEqual(harness.main(["run", "/bin/true", "/tmp/x", "--servers", p, "no-such-server"]), 2)


class Swap(unittest.TestCase):
    def run_swap(self, fails=(), highs=None, n=10, max_tried=10):
        tiers = {t: [rec("a-%s-%d" % (t, i + 1)) for i in range(n)] for t in ("large", "small", "solo")}
        tried = []
        highs = list(highs or [])

        def try_one(s):
            tried.append(s["name"])
            return "dump exit 1" if s["name"] in fails else None

        def high():
            return highs.pop(0) if highs else 0
        log = harness.swap(tiers, try_one, high, max_tried=max_tried)
        return tried, log

    def test_first_five_per_tier_in_order_then_triples(self):
        tried, log = self.run_swap(fails={"a-large-2", "a-small-1"}, highs=[10, 30, 55])
        self.assertEqual(tried[:6], ["a-large-1", "a-large-2", "a-large-3", "a-large-4", "a-large-5", "a-large-6"])
        self.assertEqual(tried[6:12], ["a-small-%d" % i for i in range(1, 7)])
        self.assertEqual(tried[12:17], ["a-solo-%d" % i for i in range(1, 6)])
        # two triples (HIGH 10, then 30), then 55 >= 50 stops
        self.assertEqual(tried[17:], ["a-large-7", "a-small-7", "a-solo-6", "a-large-8", "a-small-8", "a-solo-7"])
        self.assertEqual(log["tiers"]["large"]["used"], ["a-large-1", "a-large-3", "a-large-4", "a-large-5", "a-large-6",
                                                         "a-large-7", "a-large-8"])
        self.assertEqual(log["tiers"]["large"]["attempted"], 8)
        self.assertEqual(log["tiers"]["large"]["passed"], 7)
        self.assertEqual(log["tiers"]["large"]["failures"], [["a-large-2", "dump exit 1"]])
        self.assertEqual(log["high_count"], 55)
        self.assertEqual(log["stop"], "HIGH >= 50")

    def test_exhausted_tier_reported_never_filled_from_another(self):
        fails = {"a-solo-%d" % i for i in range(1, 8)}
        tried, log = self.run_swap(fails=fails, highs=[0, 0, 0, 0])
        solo = log["tiers"]["solo"]
        self.assertTrue(solo["exhausted"])
        self.assertEqual(len(solo["used"]), 3)
        self.assertEqual(len(log["tiers"]["large"]["used"]), 5)
        self.assertEqual(len(log["tiers"]["small"]["used"]), 5)
        self.assertIn("solo", log["stop"])
        self.assertFalse([t for t in tried if t.startswith("a-large-") and int(t.rsplit("-", 1)[1]) > 5])

    def test_incomplete_triple_is_passed_not_used(self):
        fails = {"a-solo-%d" % i for i in range(6, 11)}
        tried, log = self.run_swap(fails=fails, highs=[0, 0])
        self.assertEqual(log["tiers"]["large"]["used"], ["a-large-%d" % i for i in range(1, 6)])
        self.assertEqual(log["tiers"]["large"]["passed"], 6)
        self.assertEqual(log["tiers"]["large"]["unused"], ["a-large-6"])
        self.assertTrue(log["tiers"]["solo"]["exhausted"])

    def test_ten_tried_per_tier_at_most(self):
        tried, log = self.run_swap(highs=[0] * 20, n=12)
        self.assertEqual(max(int(t.rsplit("-", 1)[1]) for t in tried), 10)
        self.assertEqual(log["tiers"]["small"]["attempted"], 10)

    def test_short_tier_still_counts_high(self):
        tried, log = self.run_swap(fails={"a-solo-%d" % i for i in range(1, 11)}, highs=[7])
        self.assertIn("ran out before 5 passed", log["stop"])
        self.assertEqual(log["high_count"], 7)

    def test_thirty_tried_when_the_lists_hold_thirty(self):
        tried, log = self.run_swap(fails={"a-small-%d" % i for i in range(1, 25)}, highs=[0] * 20, n=30, max_tried=30)
        self.assertEqual(log["tiers"]["small"]["attempted"], 30)
        self.assertEqual(len(log["tiers"]["small"]["used"]), 6)


class SwapMain(unittest.TestCase):
    def test_swap_command_with_docker_mocked(self):
        doc = draw_doc(10)
        fails = {"a-small-%d" % i for i in range(6, 11)}  # the first triple cannot be completed
        ran = []

        def run_one(s, fastassert, out_dir, smoke, docker_host, fa_version):
            ran.append(s["name"])
            self.assertFalse(smoke)
            if s["name"] in fails:
                return "dump exit 1"  # five failed builds in a row would be infrastructure (fix1 item 3)
            os.makedirs(os.path.join(out_dir, s["name"]))
            return None
        saved = (harness.run_one, harness._tool, harness._docker_host, harness.high_count)
        harness.run_one, harness._tool = run_one, lambda fa: ("fastassert dev (abc)", None)
        harness._docker_host, harness.high_count = lambda: "unix:///x", lambda d: 0
        try:
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "draw.json")
                with open(p, "w") as f:
                    json.dump(doc, f)
                self.assertEqual(harness.main(["swap", "/bin/true", d, "--servers", p]), 0)
                self.assertEqual(sorted(os.listdir(os.path.join(d, "unused"))), ["a-large-6"])
                self.assertEqual(len(os.listdir(os.path.join(d, "results"))), 15)
                with open(os.path.join(d, "swap-log.json")) as f:
                    log = json.load(f)
                self.assertEqual(log["registry_names"]["a-solo-1"], "io.github.x/a-solo-1")
                self.assertEqual(harness.main(["swap", "/bin/true", d, "--servers", p]), 2)  # results/ exists
        finally:
            harness.run_one, harness._tool, harness._docker_host, harness.high_count = saved
        self.assertEqual(ran[15:], ["a-large-6"] + ["a-small-%d" % i for i in range(6, 11)])


class SwapMaxTried(unittest.TestCase):
    def test_swap_main_tries_the_whole_list(self):
        doc = draw_doc(30)
        fails = {"a-small-%d" % i for i in range(1, 25)}
        saved = (harness.run_one, harness._tool, harness._docker_host, harness.high_count)

        def run_one(s, fastassert, out_dir, smoke, docker_host, fa_version):
            if s["name"] in fails:
                return "dump exit 1"
            os.makedirs(os.path.join(out_dir, s["name"]))
            return None
        harness.run_one, harness._tool = run_one, lambda fa: ("fastassert dev (abc)", None)
        harness._docker_host, harness.high_count = lambda: "unix:///x", lambda d: 0
        try:
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "draw.json")
                with open(p, "w") as f:
                    json.dump(doc, f)
                self.assertEqual(harness.main(["swap", "/bin/true", d, "--servers", p]), 0)
                with open(os.path.join(d, "swap-log.json")) as f:
                    log = json.load(f)
        finally:
            harness.run_one, harness._tool, harness._docker_host, harness.high_count = saved
        self.assertEqual(log["tiers"]["small"]["attempted"], 30)
        self.assertIn("high_count", log)
        self.assertNotIn("high_v01", log)


class HighCount(unittest.TestCase):
    def test_counts_deduplicated_raw_high_rows(self):
        fd = lambda sev, ptr, detail: {"id": "MCP02.schema.path-unbounded", "severity": sev,
                                       "message": "m [%s]" % detail, "location": {"pointer": ptr}}
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "c-solo-1"))
            with open(os.path.join(d, "c-solo-1", "fastassert.lock"), "w") as f:
                json.dump({"tools": []}, f)
            with open(os.path.join(d, "c-solo-1", "audit.json"), "w") as f:
                json.dump({"findings": [
                    fd("high", "readonly/w#/inputSchema/properties/path", "no-pattern"),
                    fd("high", "full/w#/inputSchema/properties/path", "no-pattern"),       # same row, other role
                    fd("high", "full/w#/inputSchema/properties/dir", "no-prefix"),
                    fd("medium", "full/s#/inputSchema/properties/filename", "file-name"),  # MEDIUM: not counted
                    fd("medium", "full/t#/inputSchema/properties/filename", "file-name")]}, f)
            self.assertEqual(harness.high_count(d), 2)
            self.assertEqual(harness.high_count(os.path.join(d, "missing")), 0)


class LabellerInput(unittest.TestCase):
    def test_groups_like_the_ten_server_input(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "a-solo-1"))
            tool = lambda n, ann: {"role": "default", "view": "default", "name": n, "description": "Tool " + n,
                                   "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
                                   "annotations": ann}
            with open(os.path.join(d, "a-solo-1", "fastassert.lock"), "w") as f:
                json.dump({"tools": [tool("write_b", {"title": "B"}), tool("write_a", {"title": "A"})]}, f)
            fd = lambda n, sev: {"id": "MCP02.schema.path-unbounded", "severity": sev,
                                 "message": "A path parameter accepts any string [no-pattern]",
                                 "location": {"pointer": "default/%s#/inputSchema/properties/path" % n}}
            with open(os.path.join(d, "a-solo-1", "audit.json"), "w") as f:
                json.dump({"findings": [fd("write_b", "high"), fd("write_a", "high"), fd("write_a", "info")]}, f)
            out = harness.labeller_input(d)
        self.assertEqual(len(out), 1)
        g = out[0]
        self.assertEqual(list(g), ["group", "server", "rule", "severity", "detail", "param", "tools", "findings",
                                   "tool_description", "param_schema", "annotations"])
        self.assertEqual((g["server"], g["tools"], g["findings"], g["detail"], g["param"]),
                         ("a-solo-1", ["write_a", "write_b"], 2, "no-pattern", "path"))
        self.assertEqual((g["tool_description"], g["annotations"]), ("Tool write_a", {"title": "A"}))
        self.assertEqual(g["param_schema"], {"type": "string"})

    def test_cli_under_isolated_mode(self):
        # python3 -I does not put the script's folder on sys.path; precision.py must still load.
        import subprocess
        here = os.path.dirname(os.path.abspath(__file__))
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "in.jsonl")
            p = subprocess.run([sys.executable, "-I", "-B", os.path.join(here, "harness.py"), "labeller-input", d, out],
                               capture_output=True, text=True, cwd=d)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("0 groups", p.stdout)



class GeminiMinors(unittest.TestCase):
    def test_role_args_checked_for_real_credentials(self):
        errs = harness.validate([with_(roles={"default": ["--token=ghp_" + "a" * 36]}, expected_min_tools={"default": 1})])
        self.assertTrue(any("credential" in e for e in errs), errs)

    def test_pypi_installs_wheels_only(self):
        d = harness.dockerfile(with_(install={"kind": "pypi", "package": "demo", "version": "1.2.3"}))
        self.assertIn("--only-binary :all:", d)

    def test_dirty_or_unstamped_build_refused(self):
        self.assertIsNone(harness.build_problem("fastassert dev (bf05bc510af7)"))
        self.assertIsNone(harness.build_problem("fastassert 0.1.0"))
        self.assertTrue(harness.build_problem("fastassert dev (bf05bc510af7, modified)"))
        self.assertTrue(harness.build_problem("fastassert dev"))
        self.assertTrue(harness.build_problem(""))


class Fix1Validate(unittest.TestCase):
    def test_wrong_shapes_are_errors_not_crashes(self):
        for k, v in (("install", []), ("install", "npm"), ("roles", []), ("roles", {"default": "x"}), ("bin", "x"),
                     ("env", []), ("env", "A=1"), ("more_than", []), ("expected_min_tools", []), ("apt", {}),
                     ("spdx", 5), ("name", ["x"])):
            errs = harness.validate([with_(**{k: v})])
            self.assertTrue(errs, (k, v))
        self.assertTrue(harness.validate(["not a server"]))

    def test_one_error_for_a_bad_version(self):
        for v in ("1.2.3\n", "latest", "1" * 80):
            errs = harness.validate([install("npm", "demo", v)])
            self.assertEqual(len(errs), 1, errs)


class Fix1Infra(unittest.TestCase):
    """Infrastructure failures abort the swap; they are not server attrition."""

    def go(self, outcomes):
        tiers = {t: [rec("a-%s-%d" % (t, i + 1)) for i in range(10)] for t in ("large", "small", "solo")}
        tried = []

        def try_one(s):
            tried.append(s["name"])
            return outcomes.get(s["name"])
        return tried, harness.swap(tiers, try_one, lambda: 0)

    def test_containers_left_behind(self):
        tried, log = self.go({"a-large-2": "containers left behind: abc"})
        self.assertTrue(log["infrastructure"])
        self.assertEqual(tried, ["a-large-1", "a-large-2"])
        self.assertIn("containers left behind", log["stop"])
        self.assertEqual(log["tiers"]["large"]["failures"], [])

    def test_failed_sweep(self):
        tried, log = self.go({"a-small-1": "containers left behind: (sweep failed: boom)"})
        self.assertTrue(log["infrastructure"])
        self.assertEqual(tried[-1], "a-small-1")

    def test_three_consecutive_build_failures(self):
        tried, log = self.go({"a-large-1": "build failed", "a-large-2": "build failed", "a-large-3": "build failed"})
        self.assertTrue(log["infrastructure"])
        self.assertEqual(len(tried), 3)
        self.assertIn("3 builds in a row", log["stop"])

    def test_two_build_failures_then_a_pass_is_attrition(self):
        tried, log = self.go({"a-large-1": "build failed", "a-large-2": "build failed", "a-large-4": "build failed"})
        self.assertFalse(log["infrastructure"])
        self.assertEqual([x[0] for x in log["tiers"]["large"]["failures"]], ["a-large-1", "a-large-2", "a-large-4"])

    def test_swap_command_exit_code(self):
        doc = draw_doc(10)
        saved = (harness.run_one, harness._tool, harness._docker_host, harness.high_count)
        harness.run_one = lambda *a: "containers left behind: x"
        harness._tool, harness._docker_host, harness.high_count = (lambda fa: ("fastassert dev (abc)", None),
                                                               lambda: "unix:///x", lambda d: 0)
        try:
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "draw.json")
                with open(p, "w") as f:
                    json.dump(doc, f)
                self.assertEqual(harness.main(["swap", "/bin/true", d, "--servers", p]), 3)
                with open(os.path.join(d, "swap-log.json")) as f:
                    self.assertTrue(json.load(f)["infrastructure"])
        finally:
            harness.run_one, harness._tool, harness._docker_host, harness.high_count = saved


class Fix1Build(unittest.TestCase):
    def test_docker_build_has_a_15_minute_timeout(self):
        seen = []

        def sh(cmd, **kw):
            seen.append(kw.get("timeout"))
            raise harness.subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        orig = harness._sh
        harness._sh = sh
        try:
            why = harness.run_one(GOOD, "/bin/true", tempfile.mkdtemp(dir=TMP.name), False, "unix:///x", "fastassert dev (a)")
        finally:
            harness._sh = orig
        self.assertEqual(seen, [900])
        self.assertTrue(why.startswith("build failed"), why)


class Fix1Blind(unittest.TestCase):
    def results(self, d, names):
        for n in names:
            os.makedirs(os.path.join(d, n))
            with open(os.path.join(d, n, "fastassert.lock"), "w") as f:
                json.dump({"tools": [{"role": "default", "name": "t", "description": "d", "inputSchema": {}}]}, f)
            with open(os.path.join(d, n, "audit.json"), "w") as f:
                json.dump({"findings": [{"id": "MCP02.schema.path-unbounded", "severity": "high",
                                         "message": "m [no-pattern]",
                                         "location": {"pointer": "default/t#/inputSchema/properties/path"}}]}, f)

    def test_neutral_ids_and_private_map(self):
        names = ["a-large-1", "a-small-1", "a-solo-1", "a-solo-2"]
        with tempfile.TemporaryDirectory() as d:
            res = os.path.join(d, "results")
            self.results(res, names)
            out, idmap = os.path.join(d, "in.jsonl"), os.path.join(d, "id-map.json")
            self.assertEqual(harness.main(["labeller-input", res, out, "--id-map", idmap]), 0)
            with open(out) as f:
                text = f.read()
            with open(idmap) as f:
                m = json.load(f)
        for n in names:
            self.assertNotIn(n, text)
        for t in ("large", "small", "solo"):
            self.assertNotIn(t, text)
        servers = sorted(json.loads(ln)["server"] for ln in text.splitlines())
        self.assertEqual(servers, ["a-01", "a-02", "a-03", "a-04"])
        self.assertEqual(sorted(v["name"] for v in m.values()), names)
        self.assertEqual({v["tier"] for v in m.values()}, {"large", "small", "solo"})
        self.assertEqual(harness.blind_ids(names, 7), harness.blind_ids(list(reversed(names)), 7))
        self.assertNotEqual([harness.blind_ids(names, s)["a-large-1"] for s in range(8)].count("a-01"), 8)


class PrefixFromDraw(unittest.TestCase):
    def go(self, names, draw):
        d = tempfile.mkdtemp(dir=TMP.name)
        res = os.path.join(d, "results")
        Fix1Blind.results(self, res, names)
        if draw is not None:
            with open(os.path.join(d, "draw.json"), "w") as f:
                json.dump(draw, f)
        out, idmap = os.path.join(d, "in.jsonl"), os.path.join(d, "id-map.json")
        self.assertEqual(harness.main(["labeller-input", res, out, "--id-map", idmap]), 0)
        with open(out) as f:
            servers = sorted(json.loads(ln)["server"] for ln in f)
        with open(idmap) as f:
            return servers, json.load(f)

    def test_c_prefix_and_seed_come_from_draw_json(self):
        names = ["c-large-1", "c-small-1", "c-solo-1"]
        servers, m = self.go(names, {"prefix": "c", "blind_seed": "0x7b87756f", "tiers": {}})
        self.assertEqual(servers, ["c-01", "c-02", "c-03"])
        self.assertEqual({v["name"]: k for k, v in m.items()}, harness.blind_ids(names, 0x7b87756f, "c"))
        self.assertEqual({v["tier"] for v in m.values()}, {"large", "small", "solo"})

    def test_addendum_a_draw_without_prefix_is_unchanged(self):
        names = ["a-large-1", "a-small-1", "a-solo-1"]
        servers, m = self.go(names, {"seed": "0x42f65576", "tiers": {}})
        self.assertEqual(servers, ["a-01", "a-02", "a-03"])
        self.assertEqual({v["name"]: k for k, v in m.items()}, harness.blind_ids(names))
        servers2, m2 = self.go(names, None)
        self.assertEqual(m2, m)

    def test_server_names_must_carry_the_prefix(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        res = os.path.join(d, "results")
        Fix1Blind.results(self, res, ["a-solo-1"])
        with open(os.path.join(d, "draw.json"), "w") as f:
            json.dump({"prefix": "c", "blind_seed": "0x7b87756f"}, f)
        self.assertEqual(harness.main(["labeller-input", res, os.path.join(d, "in.jsonl"), "--id-map",
                                       os.path.join(d, "m.json")]), 2)

    def test_folder_without_an_audit_is_not_a_server(self):
        names = ["c-large-1", "c-small-1", "c-solo-1"]
        d = tempfile.mkdtemp(dir=TMP.name)
        res = os.path.join(d, "results")
        Fix1Blind.results(self, res, names)
        os.makedirs(os.path.join(res, ".claude"))
        with open(os.path.join(d, "draw.json"), "w") as f:
            json.dump({"prefix": "c", "blind_seed": "0x7b87756f"}, f)
        idmap = os.path.join(d, "m.json")
        self.assertEqual(harness.main(["labeller-input", res, os.path.join(d, "in.jsonl"), "--id-map", idmap]), 0)
        with open(idmap) as f:
            self.assertEqual(sorted(v["name"] for v in json.load(f).values()), names)

    def test_bad_prefix_or_seed_in_draw_refused(self):
        for draw in ({"prefix": "z", "blind_seed": "0x1"}, {"prefix": "c", "blind_seed": "zz"}, {"prefix": "c"},
                     {"prefix": "c", "blind_seed": 7}, ["not", "a", "dict"]):
            d = tempfile.mkdtemp(dir=TMP.name)
            res = os.path.join(d, "results")
            Fix1Blind.results(self, res, ["c-solo-1"])
            with open(os.path.join(d, "draw.json"), "w") as f:
                json.dump(draw, f)
            self.assertEqual(harness.main(["labeller-input", res, os.path.join(d, "in.jsonl")]), 2, draw)
            self.assertFalse(os.path.exists(os.path.join(d, "in.jsonl")))


class Fix1RunA(unittest.TestCase):
    """run-a.sh with Docker and fastassert stubbed: labeller input only after a normal swap exit."""

    def run_a(self, mode, per_tier=1):
        import subprocess
        here = os.path.dirname(os.path.abspath(__file__))
        d = tempfile.mkdtemp(dir=TMP.name)
        self.addCleanup(__import__("shutil").rmtree, d, True)  # fix2 item 8
        stub = os.path.join(d, "bin")
        os.makedirs(stub)
        with open(os.path.join(stub, "docker"), "w") as f:
            f.write("#!/bin/sh\ncase \"$1\" in\n"
                    "  info) exit 0 ;;\n"
                    "  context) echo unix:///stub.sock ;;\n"
                    "  build) exit 0 ;;\n"
                    "  image) echo sha256:" + "0" * 64 + " ;;\n"
                    "  ps) [ \"$STUB_MODE\" = sweep-fails ] && exit 1; exit 0 ;;\n"
                    "  *) exit 0 ;;\nesac\n")
        fa = os.path.join(stub, "fastassert")
        with open(fa, "w") as f:
            f.write("#!/bin/sh\ncase \"$1\" in\n  version) echo 'fastassert dev (abc123)' ;;\n"
                    "  dump) [ \"$STUB_MODE\" = ok ] || exit 1; mkdir -p .fastassert/surface;"
                    " echo '{\"role\":\"default\",\"tools\":[{\"name\":\"t\"}]}' > .fastassert/surface/default.json ;;\n"
                    "  lock) echo '{\"tools\":[]}' > fastassert.lock ;;\n"
                    "  audit) echo '{\"findings\":[]}' ;;\n  *) exit 1 ;;\nesac\n")
        for x in ("docker", "fastassert"):
            os.chmod(os.path.join(stub, x), 0o755)
        out = os.path.join(d, "a")
        os.makedirs(out)
        with open(os.path.join(out, "draw.json"), "w") as f:
            json.dump(draw_doc(per_tier), f)
        env = {"PATH": stub + os.pathsep + os.path.dirname(sys.executable) + os.pathsep + "/usr/bin:/bin",
               "FASTASSERT": fa, "STUB_MODE": mode, "HOME": d, "TMPDIR": d}
        p = subprocess.run(["bash", os.path.join(here, "run-a.sh"), out], capture_output=True, text=True, env=env)
        return p, out

    def test_normal_exit_builds_labeller_input(self):
        p, out = self.run_a("ok", per_tier=5)  # five pass per tier, then the lists end: exit 0
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(os.path.exists(os.path.join(out, "labeller-input.jsonl")), p.stderr)
        self.assertTrue(os.path.exists(os.path.join(out, "id-map.json")))
        self.assertIn("labeller-input.jsonl", p.stdout)  # hashed

    def test_short_tier_builds_no_labeller_input(self):
        p, out = self.run_a("dump-fails")  # every server fails its dump: tiers run out, swap exits 1
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertFalse(os.path.exists(os.path.join(out, "labeller-input.jsonl")))
        self.assertFalse(os.path.exists(os.path.join(out, "id-map.json")))
        self.assertIn("fewer than 5", p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        self.assertIn("swap-log.json", p.stdout)  # the files that exist are still hashed

    def test_infrastructure_abort_is_reported_as_a_crash(self):
        p, out = self.run_a("sweep-fails")
        self.assertEqual(p.returncode, 3, p.stderr)
        self.assertFalse(os.path.exists(os.path.join(out, "labeller-input.jsonl")))
        self.assertIn("not built", p.stderr)

    def test_output_dir_is_required(self):
        import subprocess
        here = os.path.dirname(os.path.abspath(__file__))
        p = subprocess.run(["bash", os.path.join(here, "run-a.sh")], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("usage", p.stderr)
        # Gemini review: a missing output directory is a usage error too (exit 2), not a cd failure.
        p = subprocess.run(["bash", os.path.join(here, "run-a.sh"), os.path.join(TMP.name, "missing")],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("no directory", p.stderr)


class Fix1Constants(unittest.TestCase):
    def test_one_constant_for_the_first_five(self):
        self.assertEqual(harness.FIRST_PER_TIER, 5)


class Fix2Canary(unittest.TestCase):
    def go(self, canary_ok):
        tiers = {t: [rec("a-%s-%d" % (t, i + 1)) for i in range(10)] for t in ("large", "small", "solo")}
        fails = {"a-large-%d" % i: "build failed" for i in range(1, 4)}
        calls = []

        def canary():
            calls.append(1)
            return canary_ok
        return harness.swap(tiers, lambda s: fails.get(s["name"]), lambda: 99, canary=canary), calls

    def test_canary_passes_failures_are_attrition(self):
        log, calls = self.go(True)
        self.assertFalse(log["infrastructure"])
        self.assertEqual(calls, [1])
        self.assertEqual(len(log["tiers"]["large"]["failures"]), 3)
        self.assertEqual(log["canary"], ["passed after a-large-3"])

    def test_canary_fails_aborts(self):
        log, calls = self.go(False)
        self.assertTrue(log["infrastructure"])
        self.assertIn("canary", log["stop"])

    def run_canary(self, rcs):
        """docker mocked: record each build's Dockerfile and flags; rcs gives each build's exit."""
        seen, rcs = [], list(rcs)

        def run(cmd, **kw):
            df = open(os.path.join(cmd[-1], "Dockerfile")).read() if cmd[:2] == ["docker", "build"] else None
            seen.append((cmd, df, kw.get("timeout")))
            r = rcs.pop(0)
            if isinstance(r, Exception):
                raise r

            class P:
                returncode = r
            return P
        orig = harness.subprocess.run
        harness.subprocess.run = run
        try:
            return harness.docker_canary(), seen
        finally:
            harness.subprocess.run = orig

    def test_canary_builds_over_the_network_on_both_bases(self):
        ok, seen = self.run_canary([0, 0])
        self.assertTrue(ok)
        self.assertEqual(len(seen), 2)
        (c1, df1, t1), (c2, df2, t2) = seen
        for c in (c1, c2):
            self.assertEqual(c[:2], ["docker", "build"])
            self.assertIn("--no-cache", c)  # a cached layer would pass without the network
            self.assertNotIn("none", c)
        self.assertIn(harness.BASES["node"], df1)
        self.assertIn("npm view npm version", df1)
        self.assertIn(harness.BASES["python"], df2)
        self.assertIn("pip download --no-deps", df2)
        self.assertIn(harness.UV, df2)
        self.assertEqual((t1, t2), (harness.BUILD_TIMEOUT, harness.BUILD_TIMEOUT))

    def test_canary_fails_on_any_failed_or_timed_out_build(self):
        self.assertFalse(self.run_canary([1])[0])
        self.assertFalse(self.run_canary([0, 1])[0])
        self.assertFalse(self.run_canary([harness.subprocess.TimeoutExpired("docker", 900)])[0])
        self.assertFalse(self.run_canary([OSError("no docker")])[0])


class Fix2BlindOrder(unittest.TestCase):
    def test_records_sorted_by_blind_id(self):
        names = ["a-large-1", "a-small-1", "a-solo-1", "a-solo-2", "a-large-2"]
        with tempfile.TemporaryDirectory() as d:
            res = os.path.join(d, "results")
            Fix1Blind.results(None, res, names)
            out = os.path.join(d, "in.jsonl")
            self.assertEqual(harness.main(["labeller-input", res, out, "--id-map", os.path.join(d, "m.json")]), 0)
            with open(out) as f:
                ids = [json.loads(ln)["server"] for ln in f]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(ids), 5)



class AddendumD(unittest.TestCase):
    """Prefix d, and the pre-fix replay's removed rows added to the labeller input (cli#21)."""

    def test_prefix_d_from_draw_json(self):
        names = ["d-large-1", "d-small-1", "d-solo-1"]
        servers, m = PrefixFromDraw.go(self, names, {"prefix": "d", "blind_seed": "0x1234abcd", "tiers": {}})
        self.assertEqual(servers, ["d-01", "d-02", "d-03"])
        self.assertEqual({v["tier"] for v in m.values()}, {"large", "small", "solo"})
        self.assertEqual(harness.TIER_IN_NAME.fullmatch("d-solo-12").group(1), "solo")
        self.assertIsNone(harness.TIER_IN_NAME.fullmatch("e-solo-1"))
        self.assertIsNone(harness.PREFIX.fullmatch("e"))

    def server(self, root, name, tools, findings):
        os.makedirs(os.path.join(root, name))
        with open(os.path.join(root, name, "fastassert.lock"), "w") as f:
            json.dump({"tools": [{"role": "default", "view": "default", "name": n, "description": "Tool " + n,
                                  "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}
                                 for n in tools]}, f)
        with open(os.path.join(root, name, "audit.json"), "w") as f:
            json.dump({"findings": [{"id": "MCP02.schema.path-unbounded", "severity": "high",
                                     "message": "A path parameter accepts any string [no-pattern]",
                                     "location": {"pointer": "default/%s#/inputSchema/properties/path" % n}}
                                    for n in findings]}, f)

    def test_removed_row_in_a_surviving_group_is_labelled(self):
        # Gemini's case: read_file(path) stays HIGH; sync(kind, path) was HIGH only before the fix, with
        # the same path schema. Grouped by schema, sync would hide in read_file's group.
        d = tempfile.mkdtemp(dir=TMP.name)
        res, also = os.path.join(d, "results"), os.path.join(d, "results-prefix")
        self.server(res, "d-solo-1", ["read_file", "sync"], ["read_file"])
        self.server(also, "d-solo-1", ["read_file", "sync"], ["read_file", "sync"])
        removed = []
        out = harness.labeller_input(res, also=also, removed=removed)
        self.assertEqual([(g["tools"], g["group"] in removed) for g in out], [(["read_file"], False), (["sync"], True)])
        self.assertEqual(len(removed), 1)
        self.assertEqual(list(out[1]), list(out[0]))  # a removed group looks like any other to a labeller

    def test_removed_groups_take_their_sorted_place(self):
        # fable DIFF-REVIEW 3: removed groups sit in build_rows order among the rest, never as a tail
        # a labeller could spot. d-solo-1's removed row sorts before d-solo-2's surviving one.
        d = tempfile.mkdtemp(dir=TMP.name)
        res, also = os.path.join(d, "results"), os.path.join(d, "results-prefix")
        self.server(res, "d-solo-1", ["sync"], [])
        self.server(also, "d-solo-1", ["sync"], ["sync"])
        self.server(res, "d-solo-2", ["read_file"], ["read_file"])
        self.server(also, "d-solo-2", ["read_file"], ["read_file"])
        removed = []
        out = harness.labeller_input(res, also=also, removed=removed)
        self.assertEqual([(g["server"], g["group"] in removed) for g in out], [("d-solo-1", True), ("d-solo-2", False)])

    def test_cli_results_server_missing_from_also_refused(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        res, also = os.path.join(d, "results"), os.path.join(d, "results-prefix")
        self.server(res, "d-solo-1", ["a"], ["a"])
        self.server(res, "d-solo-2", ["a"], ["a"])
        self.server(also, "d-solo-1", ["a"], ["a"])
        with open(os.path.join(d, "draw.json"), "w") as f:
            json.dump({"prefix": "d", "blind_seed": "0x1234abcd"}, f)
        out = os.path.join(d, "in.jsonl")
        self.assertEqual(harness.main(["labeller-input", res, out, "--also", also]), 2)
        self.assertFalse(os.path.exists(out))
        self.assertFalse(os.path.exists(os.path.join(d, "removed-groups.json")))

    def test_cli_writes_removed_groups_beside_the_input(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        res, also = os.path.join(d, "results"), os.path.join(d, "results-prefix")
        self.server(res, "d-solo-1", ["a", "b"], ["a"])
        self.server(also, "d-solo-1", ["a", "b"], ["a", "b"])
        with open(os.path.join(d, "draw.json"), "w") as f:
            json.dump({"prefix": "d", "blind_seed": "0x1234abcd"}, f)
        out, idmap = os.path.join(d, "in.jsonl"), os.path.join(d, "id-map.json")
        self.assertEqual(harness.main(["labeller-input", res, out, "--id-map", idmap, "--also", also]), 0)
        with open(out) as f:
            text = f.read()
            groups = [json.loads(ln) for ln in text.splitlines()]
        with open(os.path.join(d, "removed-groups.json")) as f:
            rg = json.load(f)
        self.assertEqual(len(groups), 2)
        self.assertEqual(rg["groups"], [g["group"] for g in groups if g["tools"] == ["b"]])
        self.assertNotIn("removed", text)
        self.assertNotIn("d-solo-1", text)  # still blind

    def test_cli_also_server_not_in_results_refused(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        res, also = os.path.join(d, "results"), os.path.join(d, "results-prefix")
        self.server(res, "d-solo-1", ["a"], ["a"])
        self.server(also, "d-solo-2", ["a"], ["a"])
        with open(os.path.join(d, "draw.json"), "w") as f:
            json.dump({"prefix": "d", "blind_seed": "0x1234abcd"}, f)
        out = os.path.join(d, "in.jsonl")
        self.assertEqual(harness.main(["labeller-input", res, out, "--also", also]), 2)
        self.assertFalse(os.path.exists(out))

    def test_without_also_no_removed_file(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        res = os.path.join(d, "results")
        self.server(res, "a-solo-1", ["a"], ["a"])
        self.assertEqual(harness.main(["labeller-input", res, os.path.join(d, "in.jsonl")]), 0)
        self.assertFalse(os.path.exists(os.path.join(d, "removed-groups.json")))


if __name__ == "__main__":
    unittest.main()
