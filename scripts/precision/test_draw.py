"""Tests for draw.py (cli#21 Addendum A): the seeded walk and the live, cached resolve, with the
network and `gh` faked."""

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import draw  # noqa: E402

REG = draw.REGISTRY
# Every temp dir lives under one root that is removed at exit (Gemini review: no leaked dirs).
TMP = tempfile.TemporaryDirectory(prefix="precision-test-")


def reg_url(name):
    return "%s/v0/servers/%s/versions" % (REG, quote(name, safe=""))


def npm_url(pkg, ver):
    return "https://registry.npmjs.org/%s/%s" % (quote(pkg, safe="@"), ver)


def pypi_url(pkg, ver):
    return "https://pypi.org/pypi/%s/%s/json" % (pkg, ver)


def version(name, ver, published="2026-10-01T00:00:00Z", packages=None, repo=None, status="active"):
    server = {"name": name, "version": ver, "packages": packages if packages is not None else []}
    if repo:
        server["repository"] = {"url": repo, "source": "github"}
    return {"server": server, "_meta": {"io.modelcontextprotocol.registry/official": {
        "status": status, "publishedAt": published, "isLatest": False}}}


def npm_pkg(pkg, ver="1.0.0", env=(), args=None):
    p = {"registryType": "npm", "registryBaseUrl": "https://registry.npmjs.org", "identifier": pkg,
         "version": ver, "transport": {"type": "stdio"}}
    if env:
        p["environmentVariables"] = [{"name": e} for e in env]
    if args is not None:
        p["packageArguments"] = args
    return p


def pypi_pkg(pkg, ver="1.0.0", hint=None):
    p = {"registryType": "pypi", "registryBaseUrl": "https://pypi.org", "identifier": pkg, "version": ver,
         "transport": {"type": "stdio"}}
    if hint:
        p["runtimeHint"] = hint
    return p


def wheel(scripts):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("demo-1.0.0.dist-info/entry_points.txt",
                   "[console_scripts]\n" + "".join("%s = demo:main\n" % s for s in scripts))
        z.writestr("demo/__init__.py", "")
    return buf.getvalue()


class Web:
    """A fake fetch and gh: url -> (status, body) and owner -> (type, followers)."""

    def __init__(self, routes=None, owners=None):
        self.routes, self.owners = dict(routes or {}), dict(owners or {})
        self.calls, self.gh_calls = [], []

    def fetch(self, url, cap=None):
        self.calls.append(url)
        self.caps = getattr(self, "caps", {})
        self.caps[url] = cap
        st, body = self.routes.get(url, (404, b'{"title":"Not Found"}'))
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        return st, body, {}

    def gh(self, owner):
        self.gh_calls.append(owner)
        if owner not in self.owners:
            return 404, None
        t, f = self.owners[owner]
        return 200, {"login": owner, "type": t, "followers": f}

    def add_server(self, name, versions):
        self.routes[reg_url(name)] = (200, {"servers": versions, "metadata": {"count": len(versions)}})

    def add_npm(self, pkg, ver="1.0.0", bin_=None, license_="MIT", git_head="a" * 40):
        m = {"name": pkg, "version": ver, "license": license_, "gitHead": git_head}
        if bin_ is not None:
            m["bin"] = bin_
        self.routes[npm_url(pkg, ver)] = (200, m)


def net(web, cache=None):
    d = tempfile.mkdtemp(dir=TMP.name)
    return draw.Net(cache or os.path.join(d, "cache.jsonl"), fetch=web.fetch, gh=web.gh,
                    sleep=lambda s: None, clock=lambda: 0.0)


def walk_doc(publishers):
    return {"publishers": [{"publisher": p, "servers": s} for p, s in publishers]}


def one(name, pkg, owner_type=("User", 5), **kw):
    """A web holding one eligible npm server."""
    w = Web(owners={name.split("/")[0][len("io.github."):]: owner_type})
    w.add_server(name, [version(name, "1.0.0", packages=[npm_pkg(pkg)], **kw)])
    w.add_npm(pkg, bin_={pkg.split("/")[-1]: "x.js"})
    return w


class Snapshot(unittest.TestCase):
    def test_hash_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "snap.json")
            with open(p, "w") as f:
                json.dump([{"name": "io.github.a/x", "stdio_packages": ["npm"]}], f)
            with open(p, "rb") as f:
                good = hashlib.sha256(f.read()).hexdigest()
            self.assertEqual(len(draw.load_snapshot(p, good)), 1)
            with self.assertRaises(ValueError):
                draw.load_snapshot(p, "0" * 64)


ENTRIES = [{"name": n, "stdio_packages": k} for n, k in (
    ("io.github.Alice/one", ["npm"]), ("io.github.alice/two", ["pypi"]), ("io.github.alice/three", ["npm", "oci"]),
    ("io.github.bob/x", ["oci"]), ("com.acme/a", ["pypi"]), ("com.acme/b", ["npm"]), ("dev.zed/z", []),
    ("io.github.carol/c", ["npm"]), ("io.github.dave/d", ["mcpb", "pypi"]))]


class Walk(unittest.TestCase):
    def test_same_seed_same_walk(self):
        a, b = draw.walk(ENTRIES, 7), draw.walk(list(reversed(ENTRIES)), 7)
        self.assertEqual(a["publishers"], b["publishers"])
        self.assertEqual(a["seed"], "0x7")
        self.assertIn("python", a)

    def test_frame_and_publishers(self):
        w = draw.walk(ENTRIES, 7)
        pubs = {p["publisher"]: p["servers"] for p in w["publishers"]}
        self.assertEqual(sorted(pubs), ["com.acme", "io.github.alice", "io.github.carol", "io.github.dave"])
        self.assertEqual(sorted(pubs["io.github.alice"]), ["io.github.Alice/one", "io.github.alice/three", "io.github.alice/two"])
        self.assertEqual(w["counts"], {"entries": 9, "in_frame": 7, "publishers": 4})

    def test_order_is_seeded(self):
        orders = {tuple(p["publisher"] for p in draw.walk(ENTRIES, s)["publishers"]) for s in range(20)}
        self.assertGreater(len(orders), 1)
        inner = {tuple(p["servers"]) for s in range(20) for p in draw.walk(ENTRIES, s)["publishers"]
                 if p["publisher"] == "io.github.alice"}
        self.assertGreater(len(inner), 1)

    def test_within_publisher_order_is_its_own_stream(self):
        # The order inside a publisher depends on the seed and the publisher, not on the others.
        w1 = draw.walk(ENTRIES, 7)
        w2 = draw.walk(ENTRIES + [{"name": "io.github.zz/q", "stdio_packages": ["npm"]}], 7)
        get = lambda w: [p["servers"] for p in w["publishers"] if p["publisher"] == "io.github.alice"][0]
        self.assertEqual(get(w1), get(w2))


class Resolve(unittest.TestCase):
    def run_(self, web, publishers, per_tier=1, vendors=(), exclude=(), packages=(), cache=None):
        return draw.resolve(walk_doc(publishers), net(web, cache), set(vendors), set(exclude), set(packages),
                            per_tier=per_tier)

    def test_record_shape(self):
        w = one("io.github.alice/one", "@alice/mcp-one")
        w.routes[reg_url("io.github.alice/one")] = (200, {"servers": [version(
            "io.github.alice/one", "1.0.0", packages=[npm_pkg("@alice/mcp-one", env=("API_KEY", "PATH", "BAD NAME"))])]})
        d = self.run_(w, [("io.github.alice", ["io.github.alice/one"])], per_tier=1)
        rec = d["tiers"]["solo"][0]
        self.assertEqual(rec, {
            "name": "a-solo-1", "spdx": "MIT", "source_commit": "a" * 40,
            "install": {"kind": "npm", "package": "@alice/mcp-one", "version": "1.0.0"},
            "bin": ["mcp-one"], "env": {"API_KEY": "dummy-not-a-secret"},
            "roles": {"default": []}, "expected_min_tools": {"default": 1},
            "registry_name": "io.github.alice/one"})
        self.assertEqual(draw.harness.validate([rec]), [])
        self.assertEqual(d["endpoint"], "/v0/servers/{name}/versions")

    def test_one_per_publisher_first_eligible(self):
        w = Web(owners={"alice": ("User", 1)})
        for n, pub in (("io.github.alice/a", "2026-11-10T00:00:00Z"), ("io.github.alice/b", "2026-10-01T00:00:00Z"),
                       ("io.github.alice/c", "2026-10-01T00:00:00Z")):
            pkg = "mcp-" + n[-1]
            w.add_server(n, [version(n, "1.0.0", published=pub, packages=[npm_pkg(pkg)])])
            w.add_npm(pkg, bin_=pkg)
        d = self.run_(w, [("io.github.alice", ["io.github.alice/a", "io.github.alice/b", "io.github.alice/c"])], per_tier=5)
        self.assertEqual([r["registry_name"] for r in d["tiers"]["solo"]], ["io.github.alice/b"])
        self.assertEqual(d["counts"]["solo"]["too-new"], 1)
        self.assertEqual(d["counts"]["solo"]["used"], 1)
        self.assertNotIn(reg_url("io.github.alice/c"), w.calls)

    def test_pin_date_cut_takes_newest_old_enough_version(self):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", "2026-10-01T00:00:00Z", [npm_pkg("mcp-a", "1.0.0")]),
                         version(n, "1.1.0", "2026-11-02T23:59:59Z", [npm_pkg("mcp-a", "1.1.0")]),
                         version(n, "1.2.0", "2026-11-03T00:00:00Z", [npm_pkg("mcp-a", "1.2.0")]),
                         version(n, "0.9.0", "2026-09-01T00:00:00Z", [npm_pkg("mcp-a", "0.9.0")], status="deleted")])
        w.add_npm("mcp-a", "1.1.0", bin_="mcp-a")
        d = self.run_(w, [("io.github.alice", [n])])
        self.assertEqual(d["tiers"]["solo"][0]["install"]["version"], "1.1.0")

    def test_no_registry_date_uses_package_time(self):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", None, [npm_pkg("mcp-a", "1.0.0")])])
        w.add_npm("mcp-a", "1.0.0", bin_="mcp-a")
        w.routes["https://registry.npmjs.org/mcp-a"] = (200, {"time": {"1.0.0": "2026-11-20T00:00:00Z"}})
        d = self.run_(w, [("io.github.alice", [n])])
        self.assertEqual(d["counts"]["solo"]["too-new"], 1)
        w.routes["https://registry.npmjs.org/mcp-a"] = (200, {"time": {"1.0.0": "2026-10-20T00:00:00Z"}})
        d = self.run_(w, [("io.github.alice", [n])])
        self.assertEqual(d["counts"]["solo"]["used"], 1)

    def test_tiers(self):
        w = Web(owners={"bigorg": ("Organization", 1000), "smallorg": ("Organization", 999), "solo": ("User", 50000)})
        pubs = []
        for owner in ("bigorg", "smallorg", "solo", "stripe"):
            n = "io.github.%s/s" % owner
            w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-" + owner)])])
            w.add_npm("mcp-" + owner, bin_="mcp-" + owner)
            pubs.append(("io.github." + owner, [n]))
        d = self.run_(w, pubs, per_tier=3, vendors={"stripe"})
        got = {r["registry_name"]: t for t, rs in d["tiers"].items() for r in rs}
        self.assertEqual(got, {"io.github.bigorg/s": "large", "io.github.smallorg/s": "small",
                               "io.github.solo/s": "solo", "io.github.stripe/s": "large"})
        self.assertNotIn("stripe", w.gh_calls)  # a vendor needs no lookup

    def test_domain_namespaces(self):
        w = Web(owners={"acme-inc": ("Organization", 3)})
        w.add_server("com.acme/a", [version("com.acme/a", "1.0.0", packages=[npm_pkg("acme-a")],
                                            repo="https://github.com/Acme-Inc/acme-mcp")])
        w.add_npm("acme-a", bin_="acme-a")
        w.add_server("dev.zed/z", [version("dev.zed/z", "1.0.0", packages=[npm_pkg("zed-z")])])
        w.add_server("com.stripe/s", [version("com.stripe/s", "1.0.0", packages=[npm_pkg("stripe-s")])])
        w.add_npm("stripe-s", bin_="stripe-s")
        w.add_server("dev.gl/g", [version("dev.gl/g", "1.0.0", packages=[npm_pkg("gl-g")],
                                          repo="https://gitlab.com/x/y")])
        d = self.run_(w, [("com.acme", ["com.acme/a"]), ("dev.zed", ["dev.zed/z"]), ("com.stripe", ["com.stripe/s"]),
                          ("dev.gl", ["dev.gl/g"])], per_tier=2, vendors={"com.stripe"})
        self.assertEqual([r["registry_name"] for r in d["tiers"]["small"]], ["com.acme/a"])
        self.assertEqual([r["registry_name"] for r in d["tiers"]["large"]], ["com.stripe/s"])
        self.assertEqual(d["counts"]["none"]["unresolvable"], 2)
        self.assertEqual(w.gh_calls, ["acme-inc"])

    def test_dedupe_owner(self):
        w = Web(owners={"acme": ("Organization", 3)})
        w.add_server("io.github.acme/a", [version("io.github.acme/a", "1.0.0", packages=[npm_pkg("acme-a")])])
        w.add_npm("acme-a", bin_="acme-a")
        w.add_server("com.acme/b", [version("com.acme/b", "1.0.0", packages=[npm_pkg("acme-b")],
                                            repo="https://github.com/ACME/b")])
        w.add_npm("acme-b", bin_="acme-b")
        d = self.run_(w, [("io.github.acme", ["io.github.acme/a"]), ("com.acme", ["com.acme/b"])], per_tier=5)
        self.assertEqual([r["registry_name"] for r in d["tiers"]["small"]], ["io.github.acme/a"])
        self.assertEqual(d["counts"]["small"]["duplicate-owner"], 1)

    def test_bad_owner_never_reaches_gh(self):
        w = Web()
        bad = ["bad_owner", "-lead", "trail-", "a--b", "x" * 40, "a.b", "a;b", "\u00e9"]
        pubs = []
        for o in bad:
            n = "io.github.%s/s" % o
            w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("p")])])
            pubs.append(("io.github." + o, [n]))
        w.add_server("com.x/s", [version("com.x/s", "1.0.0", packages=[npm_pkg("p")],
                                         repo="https://github.com/$(id)/s")])
        pubs.append(("com.x", ["com.x/s"]))
        d = self.run_(w, pubs, per_tier=1)
        self.assertEqual(w.gh_calls, [])
        self.assertEqual(d["counts"]["none"]["bad-owner"], len(bad) + 1)

    def test_bad_names_and_bins(self):
        w = Web(owners={o: ("User", 1) for o in ("a", "b", "c", "d", "e", "f")})
        cases = {
            "a": ([npm_pkg("Bad;Name")], None),                                   # bad package name
            "b": ([npm_pkg("mcp-b", "1.0.0-beta")], None),                         # not an exact version
            "c": ([npm_pkg("mcp-c")], {"x": "a.js", "y": "b.js"}),                 # ambiguous bin
            "d": ([npm_pkg("mcp-d")], {"$(id)": "a.js"}),                          # hostile bin
            "e": ([{"registryType": "oci", "identifier": "x", "version": "1"}], None),  # no npm/pypi package
            "f": ([npm_pkg("mcp-f")], None),                                       # no bin at all
        }
        pubs = []
        for o, (pk, b) in cases.items():
            n = "io.github.%s/s" % o
            w.add_server(n, [version(n, "1.0.0", packages=pk)])
            if pk and pk[0].get("identifier", "").startswith("mcp-"):
                w.add_npm(pk[0]["identifier"], pk[0]["version"], bin_=b)
            pubs.append(("io.github." + o, [n]))
        d = self.run_(w, pubs, per_tier=1)
        c = d["counts"]["solo"]
        self.assertEqual((c["bad-name"], c["pre-release"], c["no-bin"], c["no-package"], c["used"]), (1, 1, 3, 1, 0), c)
        self.assertNotIn(npm_url("Bad;Name", "1.0.0"), w.calls)

    def test_hand_picked_excluded(self):
        w = one("io.github.alice/one", "@alice/mcp-one")
        d = self.run_(w, [("io.github.alice", ["io.github.alice/one"])], packages={("npm", "@alice/mcp-one")})
        self.assertEqual(d["counts"]["solo"]["hand-picked"], 1)
        d = self.run_(w, [("io.github.alice", ["io.github.alice/one"])], exclude={"io.github.alice/one"})
        self.assertEqual(d["counts"]["none"]["hand-picked"], 1)

    def test_package_args_and_registry_base(self):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        args = [{"type": "positional", "value": "stdio", "isRequired": True},
                {"type": "named", "name": "--root", "default": "/tmp", "isRequired": True},
                {"type": "named", "name": "--optional", "value": "x"}]
        w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-a", args=args)])])
        w.add_npm("mcp-a", bin_="mcp-a")
        d = self.run_(w, [("io.github.alice", [n])])
        self.assertEqual(d["tiers"]["solo"][0]["bin"], ["mcp-a", "stdio", "--root", "/tmp", "--optional", "x"])
        bad = [{"type": "positional", "value": "{api_key}", "isRequired": True}]
        w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-a", args=bad)])])
        self.assertEqual(self.run_(w, [("io.github.alice", [n])])["counts"]["solo"]["bad-arg"], 1)  # fix2: bad arguments are bad-arg
        bare = [{"type": "named", "name": "--root", "isRequired": True}]
        w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-a", args=bare)])])
        self.assertEqual(self.run_(w, [("io.github.alice", [n])])["counts"]["solo"]["needs-arg"], 1)
        other = npm_pkg("mcp-a")
        other["registryBaseUrl"] = "https://npm.evil.example"
        w.add_server(n, [version(n, "1.0.0", packages=[other])])
        self.assertEqual(self.run_(w, [("io.github.alice", [n])])["counts"]["solo"]["no-package"], 1)

    def test_pypi_console_scripts_from_wheel(self):
        n = "io.github.alice/py"
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", packages=[pypi_pkg("mcp-py")])])
        whl = wheel(["helper", "mcp-py"])
        url = "https://files.pythonhosted.org/packages/aa/mcp_py-1.0.0-py3-none-any.whl"
        w.routes[pypi_url("mcp-py", "1.0.0")] = (200, {"info": {"license_expression": "Apache-2.0"}, "urls": [
            {"packagetype": "sdist", "filename": "mcp_py-1.0.0.tar.gz", "url": url + ".tgz", "size": 1, "digests": {"sha256": "0"}},
            {"packagetype": "bdist_wheel", "filename": "mcp_py-1.0.0-py3-none-any.whl", "url": url, "size": len(whl),
             "upload_time_iso_8601": "2026-10-01T00:00:00Z", "digests": {"sha256": hashlib.sha256(whl).hexdigest()}}]})
        w.routes[url] = (200, whl)
        d = self.run_(w, [("io.github.alice", [n])])
        rec = d["tiers"]["solo"][0]
        self.assertEqual((rec["bin"], rec["spdx"], rec["source_commit"], rec["install"]["kind"]),
                         (["mcp-py"], "Apache-2.0", "unknown", "pypi"))

    def test_pypi_wheel_checks(self):
        n = "io.github.alice/py"
        whl = wheel(["mcp-py"])

        def web(url, digest, hint=None):
            w = Web(owners={"alice": ("User", 1)})
            w.add_server(n, [version(n, "1.0.0", packages=[pypi_pkg("mcp-py", hint=hint)])])
            w.routes[pypi_url("mcp-py", "1.0.0")] = (200, {"info": {}, "urls": [
                {"packagetype": "bdist_wheel", "filename": "mcp_py-1.0.0-py3-none-any.whl", "url": url,
                 "size": len(whl), "digests": {"sha256": digest}}]})
            w.routes[url] = (200, whl)
            return w
        good = hashlib.sha256(whl).hexdigest()
        evil = web("https://evil.example/mcp_py.whl", good)
        self.assertEqual(self.run_(evil, [("io.github.alice", [n])])["counts"]["solo"]["no-bin"], 1)
        self.assertNotIn("https://evil.example/mcp_py.whl", evil.calls)
        wrong = web("https://files.pythonhosted.org/p/mcp_py.whl", "0" * 64)
        with self.assertRaises(draw.NetError):  # fix1: a wheel that fails its sha256 is transient, never cached
            self.run_(wrong, [("io.github.alice", [n])])
        # A wheel that cannot be fetched falls back to the registry's uvx hint (uvx runs the package's name).
        hinted = web("https://evil.example/mcp_py.whl", good, hint="uvx")
        self.assertEqual(self.run_(hinted, [("io.github.alice", [n])])["tiers"]["solo"][0]["bin"], ["mcp-py"])

    def test_stops_when_every_tier_is_full(self):
        w = Web(owners={"a": ("User", 1), "b": ("User", 1)})
        for o in "ab":
            n = "io.github.%s/s" % o
            w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-" + o)])])
            w.add_npm("mcp-" + o, bin_="mcp-" + o)
        d = draw.resolve(walk_doc([("io.github.a", ["io.github.a/s"]), ("io.github.b", ["io.github.b/s"])]),
                         net(w), set(), set(), set(), per_tier=1, tiers=("solo",))
        self.assertEqual(len(d["tiers"]["solo"]), 1)
        self.assertNotIn(reg_url("io.github.b/s"), w.calls)
        self.assertNotIn("b", w.gh_calls)

    def test_full_tier_skips_without_registry_call(self):
        w = Web(owners={"a": ("User", 1), "b": ("User", 1), "c": ("Organization", 1)})
        for o in "abc":
            n = "io.github.%s/s" % o
            w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-" + o)])])
            w.add_npm("mcp-" + o, bin_="mcp-" + o)
        d = self.run_(w, [("io.github." + o, ["io.github.%s/s" % o]) for o in "abc"], per_tier=1)
        self.assertEqual(d["counts"]["solo"]["tier-full"], 1)
        self.assertNotIn(reg_url("io.github.b/s"), w.calls)
        self.assertEqual(d["counts"]["solo"]["walked"], 2)

    def test_counts_add_up(self):
        w = one("io.github.alice/one", "mcp-one")
        d = self.run_(w, [("io.github.alice", ["io.github.alice/one"]), ("io.github.bad_x", ["io.github.bad_x/y"])], per_tier=2)
        total = sum(c["walked"] for c in d["counts"].values())
        causes = sum(v for c in d["counts"].values() for k, v in c.items() if k != "walked")
        self.assertEqual(total, 2)
        self.assertEqual(causes, total)

    def test_resume_from_cache_makes_no_calls(self):
        w = one("io.github.alice/one", "mcp-one")
        cache = os.path.join(tempfile.mkdtemp(dir=TMP.name), "cache.jsonl")
        pubs = [("io.github.alice", ["io.github.alice/one"])]
        first = self.run_(w, pubs, cache=cache)
        self.assertTrue(w.calls and w.gh_calls)

        class Dead(Web):
            def fetch(self, url, cap=None):
                raise AssertionError("network call on resume: " + url)

            def gh(self, owner):
                raise AssertionError("gh call on resume: " + owner)
        again = self.run_(Dead(), pubs, cache=cache)
        self.assertEqual(first["tiers"], again["tiers"])
        self.assertEqual(first["counts"], again["counts"])


class NetBounds(unittest.TestCase):
    def test_non_json_and_oversize_are_ineligible(self):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        w.routes[reg_url(n)] = (200, b"<html>not json</html>")
        cache = os.path.join(tempfile.mkdtemp(dir=TMP.name), "c.jsonl")
        with self.assertRaises(draw.NetError):  # fix1: a 200 that is not JSON is cut or broken: retry, never cache
            draw.resolve(walk_doc([("io.github.alice", [n])]), net(w, cache), set(), set(), set(), per_tier=1)
        self.assertEqual(w.calls.count(reg_url(n)), draw.RETRIES)
        with open(cache) as f:
            self.assertNotIn("not json", f.read())
        nt = net(Web())
        nt.fetch = lambda url, cap=None: (200, None, {})  # the fetcher reports a body over the cap as None
        self.assertEqual(nt.json(reg_url(n)), (200, None))

    def test_only_known_hosts(self):
        nt = net(Web())
        for url in ("http://registry.npmjs.org/x", "https://evil.example/x", "https://registry.npmjs.org.evil.example/x",
                    "https://user@pypi.org/x", "file:///etc/passwd"):
            with self.assertRaises(ValueError):
                nt.json(url)

    def test_backoff_on_429_then_success(self):
        slept, answers = [], [(429, b"", {"Retry-After": "3"}), (403, b"", {}), (200, b'{"ok": 1}', {})]
        nt = draw.Net(os.path.join(tempfile.mkdtemp(dir=TMP.name), "c.jsonl"), fetch=lambda u, cap=None: answers.pop(0),
                      gh=None, sleep=slept.append, clock=lambda: 100.0)
        self.assertEqual(nt.json("https://pypi.org/pypi/x/1/json"), (200, {"ok": 1}))
        self.assertIn(3, slept)
        self.assertEqual(len(answers), 0)

    def test_persistent_429_aborts_and_is_not_cached(self):
        cache = os.path.join(tempfile.mkdtemp(dir=TMP.name), "c.jsonl")
        nt = draw.Net(cache, fetch=lambda u, cap=None: (429, b"", {}), gh=None, sleep=lambda s: None, clock=lambda: 0.0)
        with self.assertRaises(draw.NetError):
            nt.json("https://pypi.org/pypi/x/1/json")
        self.assertFalse(os.path.exists(cache) and open(cache).read().strip())

    def test_truncated_body_is_transient(self):
        # Seen in the live run: a chunked reply cut short raised http.client.IncompleteRead.
        import http.client

        class Resp:
            status, headers = 200, {}

            def read(self, n):
                raise http.client.IncompleteRead(b"x" * 10)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with self.assertRaises(draw.NetError):
            draw.fetch_url("https://pypi.org/x", opener=lambda req, timeout: Resp())

    def test_transient_error_is_retried(self):
        answers = [draw.NetError("cut"), (200, b'{"ok": 2}', {})]

        def fetch(u, cap=None):
            a = answers.pop(0)
            if isinstance(a, Exception):
                raise a
            return a
        nt = draw.Net(os.path.join(tempfile.mkdtemp(dir=TMP.name), "c.jsonl"), fetch=fetch, gh=None,
                      sleep=lambda s: None, clock=lambda: 0.0)
        self.assertEqual(nt.json("https://pypi.org/pypi/x/1/json"), (200, {"ok": 2}))

    def test_rate_limited(self):
        t, slept = [0.0], []

        def sleep(s):
            slept.append(s)
            t[0] += s
        nt = draw.Net(os.path.join(tempfile.mkdtemp(dir=TMP.name), "c.jsonl"), fetch=lambda u, cap=None: (200, b"{}", {}),
                      gh=None, sleep=sleep, clock=lambda: t[0])
        for i in range(6):
            nt.json("https://pypi.org/pypi/x/%d/json" % i)
        self.assertGreaterEqual(t[0], 1.0 - 1e-9)  # 6 requests at <= 5 per second

    def test_real_fetch_reads_at_most_the_cap(self):
        class Resp:
            status, headers = 200, {}

            def __init__(self):
                self.asked = 0

            def read(self, n):
                self.asked += n  # an endless body: the loop must stop just past the cap
                return b"x" * n

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        r = Resp()
        st, body, _ = draw.fetch_url("https://pypi.org/x", opener=lambda req, timeout: r)
        self.assertEqual(r.asked, draw.MAX_BYTES + 1)
        self.assertIsNone(body)


class Vendors(unittest.TestCase):
    def test_vendor_file(self):
        here = os.path.dirname(os.path.abspath(__file__))
        v = draw.load_vendors(os.path.join(here, "vendors.txt"))
        self.assertGreaterEqual(len(v), 25)
        self.assertTrue({"microsoft", "stripe", "github", "anthropics"} <= v)
        self.assertTrue(all(x == x.lower() and x.strip() == x for x in v))


class Resp:
    """A fake urlopen answer that returns at most `step` bytes per read()."""

    def __init__(self, body, step=5, length=None, status=200):
        self.body, self.step, self.status = body, step, status
        self.headers = {} if length is None else {"Content-Length": str(length)}

    def read(self, n=-1):
        n = self.step if n is None or n < 0 else min(n, self.step)
        out, self.body = self.body[:n], self.body[n:]
        return out

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Fix1Reads(unittest.TestCase):
    """fable blocker: one read() can return part of a body; a cut body must never be cached."""

    def test_short_reads_are_joined(self):
        body = b'{"servers": [], "metadata": {"count": 0}}'
        st, got, _ = draw.fetch_url("https://pypi.org/x", opener=lambda req, timeout: Resp(body, 5, len(body)))
        self.assertEqual(got, body)

    def test_cap_still_holds_with_short_reads(self):
        st, got, _ = draw.fetch_url("https://pypi.org/x", cap=12, opener=lambda req, timeout: Resp(b"x" * 40, 5))
        self.assertIsNone(got)

    def test_body_shorter_than_content_length_is_transient(self):
        with self.assertRaises(draw.NetError):
            draw.fetch_url("https://pypi.org/x", opener=lambda req, timeout: Resp(b'{"a": 1', 5, 100))

    def test_cut_json_is_retried_and_never_cached(self):
        cache = os.path.join(tempfile.mkdtemp(dir=TMP.name), "c.jsonl")
        answers = [(200, b'{"servers": [', {}), (200, b'{"ok": 3}', {})]
        nt = draw.Net(cache, fetch=lambda u, cap=None: answers.pop(0), gh=None, sleep=lambda s: None, clock=lambda: 0.0)
        self.assertEqual(nt.json("https://pypi.org/pypi/x/1/json"), (200, {"ok": 3}))
        with open(cache) as f:
            lines = f.read().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertNotIn('"servers": [', lines[0])

    def test_half_written_last_cache_line_is_skipped(self):
        cache = os.path.join(tempfile.mkdtemp(dir=TMP.name), "c.jsonl")
        with open(cache, "w") as f:
            f.write(json.dumps({"key": "https://pypi.org/a", "value": [200, {"a": 1}]}) + "\n")
            f.write('{"key": "https://pypi.org/b", "value": [200, {"b"')
        nt = draw.Net(cache, fetch=lambda u, cap=None: (200, b'{"b": 2}', {}), gh=None,
                      sleep=lambda s: None, clock=lambda: 0.0)
        self.assertEqual(nt.json("https://pypi.org/a"), (200, {"a": 1}))
        self.assertEqual(nt.json("https://pypi.org/b"), (200, {"b": 2}))
        self.assertEqual(nt.requests, 1)
        draw.Net(cache, fetch=None, gh=None)  # the repaired file loads cleanly

    def test_http_error_is_closed(self):
        import urllib.error
        closed = []

        class E(urllib.error.HTTPError):
            def close(self):
                closed.append(1)

        def opener(req, timeout):
            raise E("https://pypi.org/x", 404, "nf", {}, None)
        st, body, _ = draw.fetch_url("https://pypi.org/x", opener=opener)
        self.assertEqual((st, closed), (404, [1]))


# Fixture shapes copied from the cached live registry answers (2026-11-17).
FIREBASE = {"identifier": "firebase-tools", "registryType": "npm", "runtimeArguments": [{"type": "positional", "value": "mcp"}],
            "runtimeHint": "npx", "transport": {"type": "stdio"}, "version": "14.27.0"}
DOCLING = {"identifier": "docling-rs-mcp", "registryBaseUrl": "https://pypi.org", "registryType": "pypi", "runtimeHint": "uvx",
           "transport": {"type": "stdio"}, "version": "2.22.0", "packageArguments": [
               {"description": "Directory the server may read documents from.", "format": "filepath", "isRepeated": True,
                "isRequired": True, "name": "--root", "type": "named"},
               {"choices": ["true", "false"], "default": "false", "format": "boolean", "name": "--allow-url-fetch",
                "type": "named"}]}


class Fix1Args(unittest.TestCase):
    def one_(self, pkg, npm_bin=None):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", packages=[pkg])])
        if pkg["registryType"] == "npm":
            w.add_npm(pkg["identifier"], pkg["version"], bin_=npm_bin)
        return draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)

    def test_subcommand_only_in_runtime_arguments(self):
        d = self.one_(FIREBASE, npm_bin={"firebase": "lib/bin/firebase.js"})
        self.assertEqual(d["counts"]["solo"]["runtime-args-only"], 1)

    def test_required_argument_without_value(self):
        d = self.one_(DOCLING)
        self.assertEqual(d["counts"]["solo"]["needs-arg"], 1)

    def test_fixed_values_always_included(self):
        pkg = npm_pkg("mcp-a", args=[{"type": "positional", "value": "mcp", "valueHint": "subcommand"},
                                     {"type": "named", "name": "--transport", "value": "stdio"},
                                     {"type": "named", "name": "--port", "default": "8080"},
                                     {"type": "named", "name": "--level", "default": "info", "isRequired": True}])
        d = self.one_(pkg, npm_bin="mcp-a")
        self.assertEqual(d["tiers"]["solo"][0]["bin"], ["mcp-a", "mcp", "--transport", "stdio", "--level", "info"])


class Fix1Wheels(unittest.TestCase):
    def web(self, wheels, whl):
        n = "io.github.alice/py"
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", packages=[pypi_pkg("mcp-py")])])
        urls = [{"packagetype": "bdist_wheel", "filename": f, "url": "https://files.pythonhosted.org/p/" + f,
                 "size": size, "digests": {"sha256": hashlib.sha256(whl).hexdigest()}} for f, size in wheels]
        w.routes[pypi_url("mcp-py", "1.0.0")] = (200, {"info": {}, "urls": urls})
        for f, _ in wheels:
            w.routes["https://files.pythonhosted.org/p/" + f] = (200, whl)
        return w, n

    def test_prefers_none_any_then_smallest_with_own_cap(self):
        whl = wheel(["mcp-py"])
        w, n = self.web([("mcp_py-1.0.0-cp312-manylinux.whl", 100), ("mcp_py-1.0.0-py3-none-any.whl", 9 << 20),
                         ("mcp_py-1.0.0-py2.py3-none-any.whl", 5 << 20)], whl)
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual(d["tiers"]["solo"][0]["bin"], ["mcp-py"])
        got = [u for u in w.calls if u.startswith("https://files.pythonhosted.org/")]
        self.assertEqual(got, ["https://files.pythonhosted.org/p/mcp_py-1.0.0-py2.py3-none-any.whl"])
        self.assertEqual(w.caps[got[0]], draw.WHEEL_CAP)
        self.assertEqual(draw.WHEEL_CAP, 25 << 20)

    def test_wheel_over_cap_is_its_own_cause(self):
        w, n = self.web([("mcp_py-1.0.0-py3-none-any.whl", (25 << 20) + 1)], wheel(["mcp-py"]))
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual((d["counts"]["solo"]["wheel-too-big"], d["counts"]["solo"]["no-bin"]), (1, 0))

    def test_mixed_case_script_kept(self):
        w, n = self.web([("mcp_py-1.0.0-py3-none-any.whl", 10)], wheel(["MyTool"]))
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual(d["tiers"]["solo"][0]["bin"], ["MyTool"])


class Fix1Gh(unittest.TestCase):
    def run_gh(self, rc, stderr, owner="user404"):
        class P:
            returncode, stdout = rc, b'{"login": "x", "type": "User", "followers": 1}'
        P.stderr = stderr.encode()
        orig = draw.subprocess.run
        draw.subprocess.run = lambda *a, **k: P
        try:
            return draw.gh_user(owner)
        finally:
            draw.subprocess.run = orig

    def test_status_read_from_http_line(self):
        self.assertEqual(self.run_gh(1, "gh: Not Found (HTTP 404)"), (404, None))
        self.assertEqual(self.run_gh(1, "gh: API rate limit exceeded (HTTP 403)")[0], 429)
        self.assertEqual(self.run_gh(1, "gh: too many (HTTP 429)")[0], 429)

    def test_owner_name_with_404_is_not_a_404(self):
        with self.assertRaises(draw.NetError):
            self.run_gh(1, "gh: Bad Gateway (HTTP 502) for users/user404", owner="user404")
        with self.assertRaises(draw.NetError):
            self.run_gh(1, "error connecting to api.github.com (user404)", owner="user404")


class Fix1Env(unittest.TestCase):
    def test_dangerous_env_names_skipped_and_counted(self):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        names = ("API_KEY", "DOCKER_HOST", "DOCKER_CONFIG", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "ENV",
                 "IFS", "PATH", "HOME", "FA_ROLE")
        w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-a", env=names)])])
        w.add_npm("mcp-a", bin_="mcp-a")
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual(d["tiers"]["solo"][0]["env"], {"API_KEY": "dummy-not-a-secret"})
        self.assertEqual(d["env_skipped"], len(names) - 1)
        log = [x for x in d["log"] if x["outcome"] == "used"][0]
        self.assertEqual(log["env_skipped"], len(names) - 1)


class Fix1Counts(unittest.TestCase):
    def test_servers_and_publishers_per_cause(self):
        w = Web(owners={"alice": ("User", 1)})
        for x in "abc":
            n = "io.github.alice/" + x
            w.add_server(n, [version(n, "1.0.0", "2026-11-20T00:00:00Z", [npm_pkg("mcp-" + x)])])
        d = draw.resolve(walk_doc([("io.github.alice", ["io.github.alice/a", "io.github.alice/b", "io.github.alice/c"])]),
                         net(w), set(), set(), set(), per_tier=1)
        self.assertEqual(d["counts"]["solo"]["too-new"], 3)
        self.assertEqual(d["publisher_counts"]["solo"]["too-new"], 1)
        self.assertEqual(d["publisher_counts"]["solo"]["walked"], 1)


class Fix1WalkCheck(unittest.TestCase):
    def test_resolve_refuses_a_foreign_walk(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        for seed, sha in (("0x1", draw.SNAPSHOT_SHA256), (hex(draw.SEED), "0" * 64)):
            p = os.path.join(d, "walk.json")
            with open(p, "w") as f:
                json.dump({"seed": seed, "snapshot_sha256": sha, "publishers": []}, f)
            self.assertEqual(draw.main(["resolve", "--walk", p, "--out", os.path.join(d, "draw.json")]), 2)
            self.assertFalse(os.path.exists(os.path.join(d, "draw.json")))


# Fixture shapes copied from the cached live registry answers (2026-11-17).
LEDGER = {"identifier": "model-ledger", "registryType": "pypi", "registryBaseUrl": "https://pypi.org", "version": "0.7.9",
          "transport": {"type": "stdio"}, "runtimeHint": "uvx",
          "runtimeArguments": [{"description": "Install with the MCP and CLI extras", "name": "--from", "type": "named",
                                "value": "model-ledger[mcp,cli]==0.7.9"}],
          "packageArguments": [{"description": "Start the MCP server (stdio transport)", "type": "positional", "value": "mcp"}]}
MONA = {"identifier": "monadomain-mcp", "registryType": "npm", "version": "0.1.3", "transport": {"type": "stdio"},
        "packageArguments": [{"description": "npx auto-install", "type": "positional", "value": "-y"}]}


class Fix2(unittest.TestCase):
    def one_(self, pkg, npm_bin=None, routes=None):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)}, routes=routes)
        w.add_server(n, [version(n, "1.0.0", packages=[pkg])])
        if pkg["registryType"] == "npm":
            w.add_npm(pkg["identifier"], pkg["version"], bin_=npm_bin)
        return draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)

    def test_extras_make_a_server_ineligible(self):
        for name in ("--from", "--with"):
            pkg = json.loads(json.dumps(LEDGER))
            pkg["runtimeArguments"][0]["name"] = name
            d = self.one_(pkg)
            self.assertEqual(d["counts"]["solo"]["needs-extras"], 1, name)
        plain = json.loads(json.dumps(LEDGER))
        plain["runtimeArguments"][0]["value"] = "model-ledger==0.7.9"
        self.assertEqual(self.one_(plain)["counts"]["solo"]["needs-extras"], 0)

    def test_npx_flag_dropped_and_recorded(self):
        for flag in ("-y", "--yes"):
            pkg = json.loads(json.dumps(MONA))
            pkg["packageArguments"][0]["value"] = flag
            d = self.one_(pkg, npm_bin="monadomain-mcp")
            rec = d["tiers"]["solo"][0]
            self.assertEqual(rec["bin"], ["monadomain-mcp"], flag)
            self.assertTrue(rec["npx_flag_dropped"])
            self.assertEqual(d["annotations"]["solo"]["npx-flag-dropped"], [1, 1])  # fix3: servers, publishers
            self.assertNotIn("npx-flag-dropped", d["counts"]["solo"])
            c = d["counts"]["solo"]
            self.assertEqual(sum(v for k, v in c.items() if k != "walked"), c["walked"])
            self.assertEqual(draw.harness.validate([rec]), [])

    def test_npx_flag_kept_as_bad_arg_for_pypi_and_other_bad_args(self):
        py = {"identifier": "mcp-py", "registryType": "pypi", "version": "1.0.0", "transport": {"type": "stdio"},
              "packageArguments": [{"type": "positional", "value": "-y"}]}
        self.assertEqual(self.one_(py)["counts"]["solo"]["bad-arg"], 1)
        for bad in ("-x", "$(id)", "--a=b c"):
            pkg = json.loads(json.dumps(MONA))
            pkg["packageArguments"][0]["value"] = bad
            d = self.one_(pkg, npm_bin="monadomain-mcp")
            self.assertEqual((d["counts"]["solo"]["bad-arg"], d["counts"]["solo"]["bad-name"]), (1, 0), bad)

    def test_pep440_pre_releases(self):
        for v in ("0.1.0a2", "1.0rc1", "2.0.dev3", "1.0b1", "1.0.0-beta", "1.0.0.post1.dev2"):
            pkg = npm_pkg("mcp-a", v)
            self.assertEqual(self.one_(pkg)["counts"]["solo"]["pre-release"], 1, v)

    def test_over_cap_registry_answer_is_too_large(self):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        nt = net(w)
        nt.fetch = lambda url, cap=None: (200, None, {})  # the fetcher reports an over-cap body as None
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), nt, set(), set(), set(), per_tier=1)
        self.assertEqual(d["counts"]["solo"]["too-large"], 1)

    def test_content_length_header_any_case(self):
        import http.client
        import email.parser
        hdrs = email.parser.Parser(_class=http.client.HTTPMessage).parsestr("content-length: 100\r\n\r\n")
        r = Resp(b'{"a": 1', 5)
        r.headers = hdrs
        with self.assertRaises(draw.NetError):
            draw.fetch_url("https://pypi.org/x", opener=lambda req, timeout: r)


class Fix3(unittest.TestCase):
    def test_non_string_argument_values_are_bad_arg(self):
        for val in (["-y"], {"v": "-y"}, ["mcp"], {"x": 1}, 7, True):
            pkg = json.loads(json.dumps(MONA))
            pkg["packageArguments"][0]["value"] = val
            d = Fix2.one_(self, pkg, npm_bin="monadomain-mcp")
            self.assertEqual(d["counts"]["solo"]["bad-arg"], 1, val)
            named = json.loads(json.dumps(MONA))
            named["packageArguments"] = [{"type": "named", "name": "--x", "value": val}]
            self.assertEqual(Fix2.one_(self, named, npm_bin="monadomain-mcp")["counts"]["solo"]["bad-arg"], 1, val)
        bad_name = json.loads(json.dumps(MONA))
        bad_name["packageArguments"] = [{"type": "named", "name": ["--x"], "value": "1"}]
        self.assertEqual(Fix2.one_(self, bad_name, npm_bin="monadomain-mcp")["counts"]["solo"]["bad-arg"], 1)


if __name__ == "__main__":
    unittest.main()


class GeminiFixes(unittest.TestCase):
    """PR review (Gemini): attrition causes that were mislabelled, and a bounded wheel read."""

    def test_missing_version_manifest_is_its_own_cause(self):
        n = "io.github.alice/s"
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-gone")])])  # npm answers 404
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual((d["counts"]["solo"]["no-version"], d["counts"]["solo"]["no-bin"]), (1, 0))
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", packages=[pypi_pkg("mcp-gone")])])  # PyPI answers 404
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual((d["counts"]["solo"]["no-version"], d["counts"]["solo"]["no-bin"]), (1, 0))

    def test_scoped_npm_version_url_keeps_the_scope_slash_encoded(self):
        # registry.npmjs.org answers 200 for /@scope%2Fpkg/<version> (checked live 2026-11-17).
        self.assertEqual(draw._npm_url("@scope/pkg", "1.0.0"), "https://registry.npmjs.org/@scope%2Fpkg/1.0.0")

    def test_packument_over_cap_is_too_large_not_too_new(self):
        n = "io.github.alice/a"
        w = Web(owners={"alice": ("User", 1)})
        w.add_server(n, [version(n, "1.0.0", None, [npm_pkg("mcp-a", "1.0.0")])])
        w.add_npm("mcp-a", "1.0.0", bin_="mcp-a")
        w.routes["https://registry.npmjs.org/mcp-a"] = (200, None)  # fetch_url's answer over the cap
        d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual((d["counts"]["solo"]["too-large"], d["counts"]["solo"]["too-new"]), (1, 0))

    def test_wheel_entry_points_read_is_bounded(self):
        # A deflate bomb whose header claims 100 bytes: z.read would inflate it all.
        import struct
        import tracemalloc
        import zlib
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        bomb = b"".join(c.compress(b"a" * (1 << 20)) for _ in range(64)) + c.flush()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("demo-1.0.0.dist-info/entry_points.txt", b"a" * 100)
        raw = buf.getvalue()
        name_len = struct.unpack("<H", raw[26:28])[0]
        old_len = struct.unpack("<I", raw[18:22])[0]
        start = 30 + name_len
        whl = bytearray(raw[:start] + bomb + raw[start + old_len:])
        whl[18:22] = struct.pack("<I", len(bomb))
        cd = whl.rfind(b"PK\x01\x02")
        whl[cd + 20:cd + 24] = struct.pack("<I", len(bomb))
        eocd = whl.rfind(b"PK\x05\x06")
        whl[eocd + 16:eocd + 20] = struct.pack("<I", cd)
        whl = bytes(whl)
        w, n = Fix1Wheels.web(None, [("mcp_py-1.0.0-py3-none-any.whl", len(whl))], whl)
        tracemalloc.start()
        try:
            d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(d["counts"]["solo"]["used"], 0)
        self.assertLess(peak, 16 << 20)

    def test_wheel_entry_points_other_compression_refused(self):
        # fable: ZipExtFile.read(n) bounds the inflate only for deflate; bzip2 and LZMA entries are
        # refused outright (wheels use stored or deflate).
        for method in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", method) as z:
                z.writestr("demo-1.0.0.dist-info/entry_points.txt", "[console_scripts]\nmcp-py = demo:main\n")
            whl = buf.getvalue()
            w, n = Fix1Wheels.web(None, [("mcp_py-1.0.0-py3-none-any.whl", len(whl))], whl)
            d = draw.resolve(walk_doc([("io.github.alice", [n])]), net(w), set(), set(), set(), per_tier=1)
            self.assertEqual(d["counts"]["solo"]["used"], 0, method)

    def test_env_names_that_steer_runtimes_are_refused(self):
        for e in ("NODE_OPTIONS", "NODE_PATH", "PYTHONPATH", "PYTHONSTARTUP", "TMPDIR", "TMP", "TEMP", "LD_PRELOAD",
                  "BASH_ENV"):
            self.assertEqual(draw._env({"environmentVariables": [{"name": e}]}), ({}, 1), e)
        self.assertEqual(draw._env({"environmentVariables": [{"name": "API_KEY"}]}),
                         ({"API_KEY": draw.DUMMY}, 0))


# Addendum C (plans/cli-21-fresh-seed-plan.md rev 5): prior exclusions, the run seed and prefix, and argument hardening.
def prior(names=(), publishers=(), owners=(), packages=()):
    return {"names": set(names), "publishers": set(publishers), "owners": set(owners), "packages": set(packages)}


def write_json(doc, name="x.json"):
    d = tempfile.mkdtemp(dir=TMP.name)
    p = os.path.join(d, name)
    with open(p, "w") as f:
        json.dump(doc, f)
    return p


EXCL = {"names": ["io.github.alice/one"], "publishers": ["com.acme"], "owners": ["bob"], "packages": [["npm", "x"]]}


class PriorExclusions(unittest.TestCase):
    def run_(self, web, publishers, pr, per_tier=5, **kw):
        return draw.resolve(walk_doc(publishers), net(web), set(), set(), set(), per_tier=per_tier, prior=pr, **kw)

    def test_excluded_name_goes_on_to_the_publishers_next_server(self):
        w = Web(owners={"alice": ("User", 1)})
        for n in ("io.github.alice/a", "io.github.alice/b"):
            w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("mcp-" + n[-1])])])
            w.add_npm("mcp-" + n[-1], bin_="mcp-" + n[-1])
        d = self.run_(w, [("io.github.alice", ["io.github.alice/a", "io.github.alice/b"])], prior(names={"io.github.alice/a"}))
        self.assertEqual([r["registry_name"] for r in d["tiers"]["solo"]], ["io.github.alice/b"])
        self.assertEqual(d["counts"]["none"]["excluded-prior"], 1)
        self.assertNotIn(reg_url("io.github.alice/a"), w.calls)

    def test_excluded_publisher_moves_to_the_next_publisher_for_any_domain(self):
        w = Web(owners={"alice": ("User", 1), "carol": ("User", 1)})
        for n in ("io.github.alice/a", "io.github.alice/b", "com.acme/a", "com.acme/b", "io.github.carol/c"):
            w.add_server(n, [version(n, "1.0.0", packages=[npm_pkg("p" + str(len(w.routes)))],
                                     repo="https://github.com/carol/r")])
        pubs = [("io.github.alice", ["io.github.alice/a", "io.github.alice/b"]), ("com.acme", ["com.acme/a", "com.acme/b"])]
        d = self.run_(w, pubs, prior(publishers={"io.github.alice", "com.acme"}))
        self.assertEqual(d["counts"]["none"]["excluded-prior"], 2)
        self.assertEqual(d["counts"]["none"]["walked"], 2)
        self.assertEqual(w.calls, [])
        self.assertEqual(w.gh_calls, [])

    def test_excluded_owner_is_checked_before_gh_and_duplicate_owner_any_case(self):
        w = Web(owners={"Bob": ("User", 1)})
        w.add_server("io.github.Bob/a", [version("io.github.Bob/a", "1.0.0", packages=[npm_pkg("pa")])])
        w.add_server("io.github.Bob/b", [version("io.github.Bob/b", "1.0.0", packages=[npm_pkg("pb")])])
        d = self.run_(w, [("io.github.Bob", ["io.github.Bob/a", "io.github.Bob/b"])], prior(owners={"bob"}))
        self.assertEqual(d["counts"]["none"]["excluded-prior"], 1)  # the owner is the publisher's: next publisher
        self.assertEqual((w.calls, w.gh_calls), ([], []))

    def test_custom_domain_owner_known_after_the_registry_answer(self):
        w = Web(owners={"bob": ("User", 1)})
        w.add_server("com.x/a", [version("com.x/a", "1.0.0", packages=[npm_pkg("pa")], repo="https://github.com/BOB/r")])
        w.add_server("com.x/b", [version("com.x/b", "1.0.0", packages=[npm_pkg("pb")], repo="https://github.com/bob/s")])
        d = self.run_(w, [("com.x", ["com.x/a", "com.x/b"])], prior(owners={"bob"}))
        self.assertEqual(d["counts"]["none"]["excluded-prior"], 1)
        self.assertEqual(d["counts"]["none"]["walked"], 1)
        self.assertEqual(w.gh_calls, [])

    def test_excluded_package_is_never_drawn_and_checked_before_hand_picked(self):
        w = one("io.github.alice/one", "@alice/mcp-one")
        d = draw.resolve(walk_doc([("io.github.alice", ["io.github.alice/one"])]), net(w), set(), set(),
                         {("npm", "@alice/mcp-one")}, per_tier=1, prior=prior(packages={("npm", "@alice/mcp-one")}))
        self.assertEqual(d["tiers"]["solo"], [])
        self.assertEqual(d["counts"]["solo"]["excluded-prior"], 1)
        self.assertEqual(d["counts"]["solo"]["hand-picked"], 0)

    def test_full_tier_still_reports_tier_full(self):
        # a tier filled by an earlier publisher: the later server is tier-full, never fetched
        w = one("io.github.alice/one", "@alice/mcp-one")
        w.owners["carol"] = ("User", 1)
        w.add_server("io.github.carol/c", [version("io.github.carol/c", "1.0.0", packages=[npm_pkg("x")])])
        d = draw.resolve(walk_doc([("io.github.alice", ["io.github.alice/one"]), ("io.github.carol", ["io.github.carol/c"])]),
                         net(w), set(), set(), set(), per_tier=1, prior=prior(packages={("npm", "x")}))
        self.assertEqual(d["counts"]["solo"]["tier-full"], 1)
        self.assertNotIn(reg_url("io.github.carol/c"), w.calls)

    def test_no_prior_changes_nothing(self):
        w = one("io.github.alice/one", "@alice/mcp-one")
        d = draw.resolve(walk_doc([("io.github.alice", ["io.github.alice/one"])]), net(w), set(), set(), set(), per_tier=1)
        self.assertEqual(d["tiers"]["solo"][0]["name"], "a-solo-1")
        self.assertEqual(d["prefix"], "a")
        self.assertEqual(d["counts"]["solo"]["excluded-prior"], 0)

    def test_prefix_names_records(self):
        w = one("io.github.alice/one", "@alice/mcp-one")
        d = draw.resolve(walk_doc([("io.github.alice", ["io.github.alice/one"])]), net(w), set(), set(), set(),
                         per_tier=1, prefix="c")
        self.assertEqual(d["tiers"]["solo"][0]["name"], "c-solo-1")
        self.assertEqual(d["prefix"], "c")

    def test_prefix_d_names_records(self):
        # Addendum D (cli#21)
        w = one("io.github.alice/one", "@alice/mcp-one")
        d = draw.resolve(walk_doc([("io.github.alice", ["io.github.alice/one"])]), net(w), set(), set(), set(),
                         per_tier=1, prefix="d")
        self.assertEqual((d["tiers"]["solo"][0]["name"], d["prefix"]), ("d-solo-1", "d"))


class LoadExclusions(unittest.TestCase):
    def test_good_file_lower_cases_owners_and_publishers(self):
        e = draw.load_exclusions(write_json(dict(EXCL, owners=["Bob"], publishers=["COM.acme"])))
        self.assertEqual(e, {"names": {"io.github.alice/one"}, "publishers": {"com.acme"}, "owners": {"bob"},
                             "packages": {("npm", "x")}})

    def test_bad_files_refused(self):
        bad = [
            [],                                              # not a dict
            dict(EXCL, names=[]),                            # yields no names
            dict(EXCL, names=[7]),                           # non-string name
            dict(EXCL, names=[""]),                          # empty-string name
            dict(EXCL, owners="microsoft"),                  # a string, not a list
            dict(EXCL, extra=[]),                            # unknown key
            {k: v for k, v in EXCL.items() if k != "owners"} | {"owner": ["x"]},  # misspelled key
            dict(EXCL, packages=[["npm"]]),                  # not a pair
            dict(EXCL, packages=[["go", "x"]]),              # unknown kind
            dict(EXCL, packages=[["npm", ""]]),              # empty package
        ]
        for doc in bad:
            with self.assertRaises(ValueError, msg=doc):
                draw.load_exclusions(write_json(doc))
        p = write_json({})
        with open(p, "w") as f:
            f.write("{not json")
        with self.assertRaises(ValueError):
            draw.load_exclusions(p)


class BuildExclusions(unittest.TestCase):
    def test_examined_entries_only_with_owners_packages_and_in_sample(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        cache = os.path.join(d, "resolve-cache.jsonl")
        w = Web()
        w.add_server("com.acme/a", [version("com.acme/a", "1.0.0", repo="https://github.com/Acme/r")])
        nt = net(w, cache)
        draw._registry_versions(nt, "com.acme/a")  # fills the cache, as the held-out resolve did
        prior_draw = {"tiers": {"solo": [{"name": "a-solo-1", "registry_name": "io.github.alice/one",
                                          "install": {"kind": "npm", "package": "@alice/mcp-one", "version": "1.0.0"}}]},
                      "log": [{"publisher": "io.github.alice", "server": "io.github.alice/one", "outcome": "used"},
                              {"publisher": "com.acme", "server": "com.acme/a", "outcome": "too-new"},
                              {"publisher": "io.github.zed", "server": "io.github.zed/z", "outcome": "tier-full"}]}
        insample = dict(EXCL, names=["io.github.github/github-mcp-server"], publishers=["io.github.github"],
                        owners=["github"], packages=[["npm", "@playwright/mcp"]])
        out = os.path.join(d, "exclusions.json")
        rc = draw.main(["exclusions", "--from", write_json(prior_draw), "--cache", cache,
                        "--in-sample", write_json(insample), "--out", out])
        self.assertEqual(rc, 0)
        e = draw.load_exclusions(out)
        self.assertEqual(e["names"], {"io.github.alice/one", "com.acme/a", "io.github.github/github-mcp-server"})
        self.assertEqual(e["publishers"], {"io.github.alice", "com.acme", "io.github.github"})
        self.assertEqual(e["owners"], {"alice", "acme", "github"})
        self.assertEqual(e["packages"], {("npm", "@alice/mcp-one"), ("npm", "@playwright/mcp")})
        self.assertNotIn("io.github.zed/z", e["names"])  # tier-full entries were never examined

    def test_missing_cache_or_uncached_owner_refused(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        prior_draw = {"tiers": {}, "log": [{"publisher": "com.acme", "server": "com.acme/a", "outcome": "too-new"}]}
        for cache in (os.path.join(d, "missing.jsonl"), write_json({}, "empty.jsonl")):
            with open(cache, "w") if cache.endswith("empty.jsonl") else open(os.devnull) as f:
                pass
            rc = draw.main(["exclusions", "--from", write_json(prior_draw), "--cache", cache,
                            "--in-sample", write_json(EXCL), "--out", os.path.join(d, "o.json")])
            self.assertEqual(rc, 2, cache)
            self.assertFalse(os.path.exists(os.path.join(d, "o.json")))

    def test_bad_in_sample_map_refused(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        rc = draw.main(["exclusions", "--from", write_json({"tiers": {}, "log": []}), "--cache", os.path.join(d, "c"),
                        "--in-sample", write_json({"owner": ["x"]}), "--out", os.path.join(d, "o.json")])
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(os.path.join(d, "o.json")))


class ArgsAndSeed(unittest.TestCase):
    def walk_file(self, seed):
        return write_json({"seed": seed, "snapshot_sha256": draw.SNAPSHOT_SHA256, "publishers": []}, "walk.json")

    def resolve(self, *extra, seed="0x7b87756f"):
        p = self.walk_file(seed)
        out = os.path.join(os.path.dirname(p), "draw.json")
        return draw.main(["resolve", "--walk", p, "--out", out] + list(extra)), out

    def test_bad_arguments_refused(self):
        self.assertEqual(self.resolve("--seed", "0x7b87756f")[0], 1)  # control: good arguments, empty tiers
        for extra in (["--exclude", "--per-tier", "30"], ["--excludes", "x"], ["--seed", "0xZZ"], ["--seed", "-1"],
                      ["--per-tier"], ["--per-tier", "0"], ["--per-tier", "x"], ["--seed", "0x7b87756f", "--seed", "0x1"],
                      ["extra"], ["--prefix", "z"], ["--prefix", "e"], ["--prefix", "c-"], ["--prefix", "cd"], ["--per-tier", "\u00b2"],
                      ["--vendors", "/nonexistent/vendors.txt"]):
            rc, out = self.resolve(*extra)
            self.assertEqual(rc, 2, extra)
            self.assertFalse(os.path.exists(out), extra)

    def test_walk_publishers_must_be_a_list(self):
        p = write_json({"seed": "0x7b87756f", "snapshot_sha256": draw.SNAPSHOT_SHA256, "publishers": "x"}, "walk.json")
        out = os.path.join(os.path.dirname(p), "draw.json")
        self.assertEqual(draw.main(["resolve", "--walk", p, "--out", out, "--seed", "0x7b87756f"]), 2)
        self.assertFalse(os.path.exists(out))

    def test_walk_seed_must_parse(self):
        for bad in (None, 7, True, "zz", "0xZZ", ""):
            rc, out = self.resolve("--seed", "0x7b87756f", seed=bad)
            self.assertEqual(rc, 2, bad)
            self.assertFalse(os.path.exists(out))

    def test_prefix_d_accepted(self):
        # Addendum D (cli#21): the control's good arguments plus --prefix d are not a usage error.
        rc, out = self.resolve("--seed", "0x7b87756f", "--prefix", "d")
        self.assertEqual(rc, 1)

    def test_seed_mismatch_refused(self):
        rc, out = self.resolve("--seed", "0x1")
        self.assertEqual(rc, 2)
        rc, out = self.resolve(seed=hex(draw.SEED))  # no --seed: the default must match the walk
        self.assertNotEqual(rc, 2)

    def test_seed_compared_as_an_integer_and_recorded(self):
        rc, out = self.resolve("--seed", "2072474991", "--prefix", "c", "--per-tier", "30")
        self.assertEqual(rc, 1)
        with open(out) as f:
            d = json.load(f)
        self.assertEqual((d["prefix"], d["blind_seed"], d["per_tier"]), ("c", "0x7b87756f", 30))

    def test_exclude_recorded_in_draw_json(self):
        ex = write_json(EXCL)
        rc, out = self.resolve("--seed", "0x7b87756f", "--exclude", ex)
        self.assertEqual(rc, 1)
        with open(out) as f:
            d = json.load(f)
        with open(ex, "rb") as f:
            self.assertEqual(d["exclusions"]["sha256"], hashlib.sha256(f.read()).hexdigest())
        self.assertEqual(d["exclusions"]["excluded"], 0)

    def test_walk_arguments_refused(self):
        d = tempfile.mkdtemp(dir=TMP.name)
        for argv in (["walk", "--snapshot", "s", "--out"], ["walk", "--snapshot", "s", "--out", "o", "x"],
                     ["walk", "--snapshot", "s", "--out", "o", "--seed", "0xZZ"],
                     ["walk", "--snapshot", "--out", "o"]):
            self.assertEqual(draw.main(argv), 2, argv)
        self.assertEqual(os.listdir(d), [])
