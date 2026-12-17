"""The v0.1 precision sample harness (cli#21). Standard library only; run with `python3 -I`.

  harness.py check [--servers <file>]                                validate the server list
  harness.py run <fastassert> <out-dir> [--smoke] [--servers <file>] [server ...]
  harness.py swap <fastassert> <out-dir> --servers <draw.json>       Addenda A, C: run in order, swap failures
  harness.py labeller-input <results-dir> <out.jsonl> [--id-map <private.json>] [--also <pre-fix-dir>]
                                                                     group rows for the blind labellers; with
                                                                     --id-map, servers get neutral ids a-01...;
                                                                     with --also (Addendum D), the HIGH rows the
                                                                     fix removed are added, and their group ids
                                                                     go to removed-groups.json beside out.jsonl

--servers reads servers.json's shape ({"servers": [...]}) or draw.json's ({"tiers": {tier: [...]}});
every tier is validated before anything is built. The default is servers.json beside this script.

For each server: build a pinned image (with network), then run `fastassert dump` on the host in a
fresh temp directory whose `--cmd` is a locked-down `docker run` (no network, no mounts, read-only
root, no capabilities, non-root). Server code never sees the results, the config or the binary.
Each role is chosen by a random token in ci.roleEnv rather than by its flags, so a role's arguments
live only in launch.sh. (dump's forwarded-value check, D13, covers env: names, not roleEnv values,
so nothing here relies on it.) Installs are bounded by the pin date (npm --before, uv
--exclude-newer); Go modules are fixed by their go.sum. Containers carry a per-run label and are
force-removed afterwards; the run fails if one is left or the sweep itself fails. --smoke stops
after dump and prints tool counts per role.
"""

import json
import os
import random
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time

BASES = {  # pinned by digest (Docker Hub, 2026-11-16)
    "node": "node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee",
    "python": "python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df",
    "golang-1.26": "golang:1.26-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0",
    "golang-1.27": "golang:1.27-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea",
    "debian": "debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc",
}
DOCKER_FLAGS = ("-i --rm --init --network none --read-only --tmpfs /tmp:exec,size=256m --cap-drop ALL "
                "--security-opt no-new-privileges -u 65534:65534 --pids-limit 256 --memory 1g -e HOME=/tmp")
# Every pattern is used with fullmatch and ends in \Z ($ would accept a trailing newline); classes
# are spelled in ASCII because \d also matches non-ASCII digits.
EXACT = re.compile(r"v?[0-9]+(\.[0-9]+)*\Z")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
RESERVED = {"FA_ROLE", "DOCKER_HOST", "HOME", "PATH"}
# Env names a server entry may not set, even to a dummy: they steer Docker, the loader, the shell, a
# runtime (Node, Python) or where temporary files go on the read-only root.
ENV_REFUSED = re.compile(r"(DOCKER_.*|LD_.*|DYLD_.*|BASH_ENV|ENV|IFS|PATH|HOME|NODE_OPTIONS|NODE_PATH|PYTHON.*"
                         r"|TMPDIR|TMP|TEMP)\Z")
APT_NAME = re.compile(r"[a-z0-9][a-z0-9.+-]*\Z")
PACKAGE = {  # name pattern and length cap per install kind; ".." is refused for every kind
    "npm": (re.compile(r"(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*\Z"), 214),
    "pypi": (re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?\Z"), 100),
    "go": (re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*\Z"), 200),  # first character: not "-" (a flag) or "/"
}
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
BIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
# Arguments after the command: a long flag with an optional plain value, or a plain word (an
# absolute path such as filesystem's /tmp counts as one).
BIN_ARG = re.compile(r"--[a-z0-9-]+(=[A-Za-z0-9._,:/-]*)?\Z|/?[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\Z")
LINE = re.compile(r"[ -~]{1,200}\Z")  # spdx and source_commit: one printable ASCII line (pins.txt)
BUILD_TIMEOUT = 15 * 60
FIRST_PER_TIER = 5  # Addendum A: servers per tier before the triples
INFRA_BUILDS = 3  # this many failed builds in a row is the Docker host, not the servers
UV = "uv==0.13.6"  # PyPI 2026-10-27
PIN_DATE = "2026-11-02"  # every pin, and every transitive dependency, is no newer than this
# Shapes of real credentials (a subset of internal/secrets): dummies must never look like one.
REAL = re.compile(r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_|(AKIA|ASIA)[A-Z0-9]{16}|xox[abprs]-|"
                  r"sk-ant-|sk-proj-|AIza[0-9A-Za-z_-]{30,}|(sk|rk)_live_|-----BEGIN")


def _ok(pattern, v, cap=None):
    return isinstance(v, str) and (cap is None or len(v) <= cap) and pattern.fullmatch(v) is not None


def _bin_problem(b):
    if not isinstance(b, list) or not b or not all(isinstance(a, str) for a in b):
        return "bin must be a non-empty list of strings"
    if not _ok(BIN, b[0]):
        return "bin command %r is not a plain command name" % b[0][:80]
    for a in b[1:]:
        if not _ok(BIN_ARG, a) or ".." in a:
            return "bin argument %r is not a plain flag or word" % a[:80]
    return None


def _shape_problems(s):
    """Wrong JSON shapes, reported as errors before any field is read (never a crash)."""
    want = {"install": dict, "roles": dict, "env": dict, "more_than": dict, "expected_min_tools": dict, "apt": list,
            "name": str, "spdx": str, "source_commit": str}
    out = ["%s must be a %s" % (k, t.__name__) for k, t in want.items() if k in s and not isinstance(s[k], t)]
    if not out:
        out += ["roles.%s must be a list of strings" % r for r, a in s.get("roles", {}).items()
                if not isinstance(a, list) or not all(isinstance(x, str) for x in a)]
        out += ["more_than.%s must name a role" % k for k, v in s.get("more_than", {}).items() if not isinstance(v, str)]
    return out


def validate(servers):
    errs, names = [], set()
    for i, s in enumerate(servers):
        if not isinstance(s, dict):
            errs.append("#%d: a server must be an object" % i)
            continue
        n = s.get("name") if isinstance(s.get("name"), str) else "#%d" % i
        shape = _shape_problems(s)
        if shape:
            errs += ["%s: %s" % (n[:80], e) for e in shape]
            continue
        if not _ok(NAME, n):
            errs.append("%r: name must match %s" % (n[:80], NAME.pattern))
            n = "#%d" % i
        if n in names:
            errs.append("%s: duplicate name" % n)
        names.add(n)
        inst = s.get("install") or {}
        pat = PACKAGE.get(inst.get("kind"))
        pkg = inst.get("package")
        if pat and pkg and not (_ok(pat[0], pkg, pat[1]) and ".." not in pkg):
            errs.append("%s: install.package %r is not a valid %s name" % (n, str(pkg)[:80], inst.get("kind")))
        if not exact_version(inst.get("version")):
            errs.append("%s: install.version must be an exact version of at most 64 characters, got %r"
                        % (n, str(inst.get("version"))[:80]))
        for k in ("spdx", "source_commit"):
            if s.get(k) and not _ok(LINE, s.get(k)):
                errs.append("%s: %s must be one printable ASCII line of at most 200 characters" % (n, k))
        if inst.get("kind") not in ("npm", "pypi", "go"):
            errs.append("%s: install.kind must be npm, pypi or go" % n)
        if inst.get("kind") == "go" and "golang-" + str(inst.get("go", "1.26")) not in BASES:
            errs.append("%s: install.go %r has no pinned build image" % (n, inst.get("go")))
        apt = s.get("apt", [])
        if not all(_ok(APT_NAME, a) for a in apt):
            errs.append("%s: apt must be a list of Debian package names" % n)
        if not inst.get("package"):
            errs.append("%s: install.package is required" % n)
        for k in ("spdx", "source_commit"):
            if not s.get(k):
                errs.append("%s: %s is required" % (n, k))
        why = _bin_problem(s.get("bin"))
        if why:
            errs.append("%s: %s" % (n, why))
        roles = s.get("roles") or {}
        if not roles:
            errs.append("%s: roles is required" % n)
        counts = s.get("expected_min_tools")
        if not isinstance(counts, dict):
            errs.append("%s: expected_min_tools is required" % n)
        else:
            for r in roles:
                if not isinstance(counts.get(r), int) or counts[r] < 1:
                    errs.append("%s: expected_min_tools.%s must be a positive integer" % (n, r))
        for k, v in (s.get("env") or {}).items():
            if not _ok(ENV_NAME, k) or k in RESERVED or ENV_REFUSED.fullmatch(k):
                errs.append("%s: env name %r is not allowed" % (n, k))
            if REAL.search(str(v)):
                errs.append("%s: env %s looks like a real credential; use a dummy" % (n, k))
        for r, args in roles.items():
            if any(REAL.search(str(a)) for a in args or []):
                errs.append("%s: role %s args look like a real credential; use a dummy" % (n, r))
        for hi, lo in (s.get("more_than") or {}).items():
            if hi not in roles or lo not in roles:
                errs.append("%s: more_than %s > %s names a role that does not exist" % (n, hi, lo))
    return errs


def exact_version(v):
    """One check for a pinned version: digits and dots (optional v), at most 64 characters."""
    return _ok(EXACT, v, 64)


def build_problem(version_line):
    """Why this fastassert build must not produce published numbers, or None if it may."""
    v = version_line.strip()
    if not v.startswith("fastassert "):
        return "cannot read the fastassert version"
    if ", modified" in v:
        return "fastassert was built from a modified tree; build from a clean commit"
    if v == "fastassert dev":
        return "fastassert dev build carries no commit; build from a git checkout"
    return None


def dockerfile(s, pin_date=PIN_DATE):
    inst = s["install"]
    pkg, ver = inst["package"], inst["version"]
    apt = ""
    if s.get("apt"):
        apt = ("RUN apt-get update && apt-get install -y --no-install-recommends %s && rm -rf /var/lib/apt/lists/*\n"
               % " ".join(s["apt"]))
    if inst["kind"] == "npm":
        return ("FROM %s\n%sRUN npm install -g --ignore-scripts --before=%s %s@%s && npm cache clean --force\n"
                % (BASES["node"], apt, pin_date, pkg, ver))
    if inst["kind"] == "pypi":
        return ("FROM %s\n%sRUN pip install --no-cache-dir %s && uv pip install --system --no-cache --only-binary :all: --exclude-newer %s %s==%s\n"
                % (BASES["python"], apt, UV, pin_date, pkg, ver))
    return ("FROM %s AS build\nRUN CGO_ENABLED=0 GOTOOLCHAIN=local GOBIN=/out go install %s@%s\nFROM %s\n%s"
            "COPY --from=build /out/ /usr/local/bin/\n" % (BASES["golang-" + inst.get("go", "1.26")], pkg, ver, BASES["debian"], apt))


def config_yaml(s, tokens, docker_host):
    """fastassert.yaml as JSON (YAML accepts it): one roleEnv per role, carrying its token, the
    dummy credentials and the Docker endpoint for the client."""
    role_env = {}
    for r in s["roles"]:
        env = {"FA_ROLE": tokens[r], "DOCKER_HOST": docker_host}
        env.update(s.get("env") or {})
        role_env[r] = env
    return json.dumps({"schemaVersion": 1, "roles": list(s["roles"]), "ci": {"roleEnv": role_env}}, indent=2) + "\n"


def launch_sh(s, tokens, image, run_id):
    """The --cmd target: choose the role's arguments by token, then exec the locked-down container."""
    cases = "".join("  %s) set -- %s ;;\n" % (shlex.quote(tokens[r]), " ".join(shlex.quote(a) for a in args))
                    for r, args in s["roles"].items())
    env = " ".join("-e %s" % k for k in sorted(s.get("env") or {}))
    bin_ = " ".join(shlex.quote(b) for b in s["bin"])
    return ("#!/bin/sh\n# Generated by scripts/precision/harness.py (cli#21).\nset -eu\ncase \"${FA_ROLE:-}\" in\n%s"
            "  *) echo 'unknown role token' >&2; exit 2 ;;\nesac\nexec docker run %s --label fa-prec=%s %s %s %s \"$@\"\n"
            % (cases, DOCKER_FLAGS, shlex.quote(run_id), env, shlex.quote(image), bin_))


def shortfalls(s, got):
    out = []
    for r, want in s["expected_min_tools"].items():
        if got.get(r, 0) < want:
            out.append("%s: %d tools, expected at least %d" % (r, got.get(r, 0), want))
    for hi, lo in (s.get("more_than") or {}).items():
        if got.get(hi, 0) <= got.get(lo, 0):
            out.append("%s (%d) does not list more tools than %s (%d)" % (hi, got.get(hi, 0), lo, got.get(lo, 0)))
    return out


def _sh(cmd, **kw):
    print("+ " + " ".join(shlex.quote(c) for c in cmd), file=sys.stderr)
    return subprocess.run(cmd, **kw)


def _docker_host():
    out = subprocess.run(["docker", "context", "inspect", "-f", "{{.Endpoints.docker.Host}}"],
                         capture_output=True, text=True, check=True).stdout.strip()
    return out


def _sweep(run_id):
    """Remove this run's containers; return what is left. A docker error counts as left behind."""
    try:
        ls = ["docker", "ps", "-aq", "--filter", "label=fa-prec=" + run_id]
        ids = subprocess.run(ls, capture_output=True, text=True, check=True).stdout.split()
        if ids:
            subprocess.run(["docker", "rm", "-f"] + ids, capture_output=True, check=True)
        return subprocess.run(ls, capture_output=True, text=True, check=True).stdout.split()
    except (subprocess.CalledProcessError, OSError) as e:
        return ["(sweep failed: %s)" % e]


def _counts(work):
    got = {}
    d = os.path.join(work, ".fastassert", "surface")
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if f.endswith(".json"):
            with open(os.path.join(d, f)) as fh:
                doc = json.load(fh)
            got[doc.get("role", f[:-5])] = len(doc.get("tools") or [])
    return got


def run_one(s, fastassert, out_dir, smoke, docker_host, fa_version):
    name, run_id = s["name"], "fa-prec-" + secrets.token_hex(6)
    image = "fa-prec-%s:%s" % (name, re.sub(r"[^A-Za-z0-9_.-]", "-", s["install"]["version"]))
    with tempfile.TemporaryDirectory() as ctx:
        with open(os.path.join(ctx, "Dockerfile"), "w") as f:
            f.write(dockerfile(s))
        try:
            b = _sh(["docker", "build", "--progress=plain", "-t", image, ctx], capture_output=True, text=True,
                    timeout=BUILD_TIMEOUT)
        except subprocess.TimeoutExpired:
            return "build failed (timed out after %d s)" % BUILD_TIMEOUT
        if b.returncode != 0:
            print("\n".join((b.stdout + b.stderr).splitlines()[-30:]), file=sys.stderr)
            return "build failed"
    digest = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", image],
                            capture_output=True, text=True).stdout.strip()
    if not digest.startswith("sha256:"):
        return "no image digest for %s" % image
    tokens = {r: "fa-role-%s-%s" % (secrets.token_hex(8), r) for r in s["roles"]}
    with tempfile.TemporaryDirectory() as work:
        with open(os.path.join(work, "fastassert.yaml"), "w") as f:
            f.write(config_yaml(s, tokens, docker_host))
        launch = os.path.join(work, "launch.sh")
        with open(launch, "w") as f:
            f.write(launch_sh(s, tokens, image, run_id))
        try:
            dump = _sh([fastassert, "dump", "--allow-sensitive-env", "--startup-timeout", "60s",
                        "--cmd", "sh " + shlex.quote(launch)], cwd=work)
        finally:
            left = _sweep(run_id)
        if left:
            return "containers left behind: %s" % " ".join(left)
        got = _counts(work)
        short = shortfalls(s, got)
        print("%s: dump exit %d, tools %s%s" % (name, dump.returncode, json.dumps(got, sort_keys=True),
                                                 "; SHORT: " + "; ".join(short) if short else ""))
        if dump.returncode != 0:
            return "dump exit %d" % dump.returncode
        if smoke:
            return "; ".join(short) or None
        if short:
            return "; ".join(short)
        if _sh([fastassert, "lock", "--update"], cwd=work).returncode != 0:
            return "lock --update failed"
        audit = _sh([fastassert, "audit", "-f", "json"], cwd=work, capture_output=True, text=True)
        if audit.returncode not in (0, 1):
            return "audit exit %d: %s" % (audit.returncode, audit.stderr[-400:])
        dest = os.path.join(out_dir, name)
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, "audit.json"), "w") as f:
            f.write(audit.stdout)
        with open(os.path.join(work, "fastassert.lock")) as src, open(os.path.join(dest, "fastassert.lock"), "w") as f:
            f.write(src.read())
        with open(os.path.join(dest, "pins.txt"), "w") as f:
            f.write("server %s\npackage %s %s %s\nsource_commit %s\nspdx %s\nimage %s\nfastassert %s\npin_date %s\n"
                    "run_date %s\ntools %s\n" % (
                        name, s["install"]["kind"], s["install"]["package"], s["install"]["version"], s["source_commit"],
                        s["spdx"], digest, fa_version, PIN_DATE, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        json.dumps(got, sort_keys=True)))
    return None


TIER_ORDER = ("large", "small", "solo")


def load_tiers(path):
    """{tier: [server, ...]} in draw order; servers.json's shape is the one tier "servers"."""
    with open(path) as f:
        doc = json.load(f)
    if isinstance(doc.get("tiers"), dict):
        return {t: doc["tiers"][t] for t in TIER_ORDER + tuple(sorted(set(doc["tiers"]) - set(TIER_ORDER)))
                if t in doc["tiers"]}
    return {"servers": doc["servers"]}


def _validate_tiers(tiers):
    errs = []
    for t, servers in tiers.items():
        if not isinstance(servers, list) or not all(isinstance(x, dict) for x in servers):
            errs.append("tier %s: not a list of servers" % t)
            continue
        errs += ["tier %s: %s" % (t, e) for e in validate(servers)]
    if not errs:
        errs = validate([x for servers in tiers.values() for x in servers])  # names unique across tiers
    return errs


class _Infra(Exception):
    """The Docker host failed, not the server: stop the swap."""


def infra_problem(why, builds_in_a_row):
    """Why this failure is the infrastructure's, or None for ordinary server attrition."""
    if why.startswith("containers left behind"):  # includes a failed sweep
        return why
    if why.startswith("build failed") and builds_in_a_row >= INFRA_BUILDS:
        return "%d builds in a row failed (last: %s)" % (builds_in_a_row, why)
    return None


CANARIES = (  # tiny networked builds on the pinned bases: they need the Docker daemon, the registry and npm/PyPI
    "FROM %s\nRUN npm view npm version\n" % BASES["node"],
    "FROM %s\nRUN pip download --no-deps --no-cache-dir -d /tmp/canary %s\n" % (BASES["python"], UV),
)


def docker_canary():
    """Is the build host sound? Each canary builds with --no-cache (a cached layer would pass without
    the network), on the default build network, within BUILD_TIMEOUT."""
    for df in CANARIES:
        with tempfile.TemporaryDirectory() as ctx:
            with open(os.path.join(ctx, "Dockerfile"), "w") as f:
                f.write(df)
            try:
                if subprocess.run(["docker", "build", "--no-cache", "--progress=plain", ctx], capture_output=True,
                                  timeout=BUILD_TIMEOUT).returncode != 0:
                    return False
            except (subprocess.TimeoutExpired, OSError):
                return False
    return True


def swap(tiers, try_one, high_count, first=FIRST_PER_TIER, target=50, max_tried=10, canary=None):
    """Addenda A and C: in each tier, in order, run servers until `first` pass; then add one passing
    server per tier at a time (a full triple) until the HIGH count reaches `target` or a tier runs out
    (`max_tried` tried, or its list ends). A tier never borrows from another; the passes of a triple
    that cannot be completed are logged as passed but not used. try_one(server) returns None or why it
    failed; high_count() returns the number of HIGH rows so far (logged on a short tier too).
    Containers left behind, a failed sweep, or INFRA_BUILDS failed builds in a row stop the swap with
    log["infrastructure"] set: they are the Docker host's failures, not the servers'. Before stopping on
    builds, canary() checks the host; if it passes, the builds count as server attrition."""
    log = {"tiers": {t: {"attempted": 0, "passed": 0, "used": [], "unused": [], "failures": [], "exhausted": False}
                     for t in tiers}, "high_count": None, "stop": None, "infrastructure": False, "canary": []}
    pos = {t: 0 for t in tiers}
    builds = [0]
    try:
        return _swap(tiers, try_one, high_count, first, target, max_tried, log, pos, builds, canary)
    except _Infra as e:
        log["infrastructure"] = True
        log["stop"] = "infrastructure: %s" % e
        return log


def _swap(tiers, try_one, high_count, first, target, max_tried, log, pos, builds, canary):
    def next_pass(t):
        lt = log["tiers"][t]
        while pos[t] < len(tiers[t]) and lt["attempted"] < max_tried:
            s = tiers[t][pos[t]]
            pos[t] += 1
            lt["attempted"] += 1
            why = try_one(s)
            builds[0] = builds[0] + 1 if why and why.startswith("build failed") else 0
            problem = why and infra_problem(why, builds[0])
            if problem and why.startswith("build failed"):
                if canary is not None and canary():
                    log["canary"].append("passed after %s" % s["name"])
                    builds[0], problem = 0, None
                else:
                    problem += "; the Docker canary failed too" if canary is not None else ""
            if problem:
                raise _Infra("%s: %s" % (s["name"], problem))
            if why is None:
                lt["passed"] += 1
                return s["name"]
            lt["failures"].append([s["name"], why])
        lt["exhausted"] = True
        return None

    for t in tiers:
        while len(log["tiers"][t]["used"]) < first:
            n = next_pass(t)
            if n is None:
                break
            log["tiers"][t]["used"].append(n)
    short = [t for t in tiers if len(log["tiers"][t]["used"]) < first]
    if short:
        log["high_count"] = high_count()
        log["stop"] = "tier(s) %s ran out before %d passed; not filled from another tier" % (", ".join(short), first)
        return log
    while True:
        h = high_count()
        log["high_count"] = h
        if h >= target:
            log["stop"] = "HIGH >= %d" % target
            return log
        got = {}
        for t in tiers:
            n = next_pass(t)
            if n is None:
                break
            got[t] = n
        if len(got) < len(tiers):
            for t, n in got.items():
                log["tiers"][t]["unused"].append(n)
            out = [t for t in tiers if t not in got]
            log["stop"] = "tier %s ran out (%d tried) with HIGH %d < %d" % (
                out[0], log["tiers"][out[0]]["attempted"], h, target)
            return log
        for t, n in got.items():
            log["tiers"][t]["used"].append(n)


def _precision():
    """precision.py beside this file (python3 -I does not put the script's folder on sys.path)."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import precision
    return precision


def labeller_input(results_dir, also=None, removed=None):
    """The blind labellers' input, in the format of plans/precision-v0.1/second-labeller-input.jsonl:
    one record per group of precision.build_rows, in row order, with the description, schema and
    annotations of the group's alphabetically first tool (description cut to 2,000 characters).
    With also (Addendum D, the pre-fix replay), the rows of precision.removed_rows join them, sorted
    into build_rows' order so a removed group sits among the rest, never as a tail (same format); their
    group ids are appended to removed (a list) when it is given. ValueError from removed_rows passes up."""
    precision = _precision()
    companion = []
    rows = precision.build_rows(results_dir, companion=companion)
    gone = set()
    if also is not None:
        extra = precision.removed_rows(results_dir, also, companion=companion)
        gone = {r["group"] for r in extra}
        rows = sorted(rows + extra, key=precision.row_order)
    out = _records(rows, companion)
    if removed is not None:
        removed.extend(g["group"] for g in out if g["group"] in gone)
    return out


def _records(rows, companion):
    comp = {(c["server"], c["rule"], c["detail"], c["tool"], c["param"], c["group"]): c for c in companion}
    groups = {}
    for r in rows:
        groups.setdefault(r["group"], []).append(r)
    out = []
    for g, rs in groups.items():
        first, tools = rs[0], sorted({r["tool"] for r in rs})
        rep = next(r for r in rs if r["tool"] == tools[0])
        c = comp.get((rep["server"], rep["rule"], rep["detail"], rep["tool"], rep["param"], rep["group"]), {})
        out.append({"group": g, "server": first["server"], "rule": first["rule"], "severity": first["severity"],
                    "detail": first["detail"], "param": first["param"], "tools": tools, "findings": len(rs),
                    "tool_description": (c.get("description") or "")[:2000], "param_schema": c.get("param_schema"),
                    "annotations": c.get("annotations")})
    return out


BLIND_SEED = 0x42f65576  # Addendum A; a draw.json with "prefix" and "blind_seed" (Addendum C) names its own
TIER_IN_NAME = re.compile(r"[acd]-([a-z]+)-[0-9]+\Z")
PREFIX = re.compile(r"[acd]\Z")


def blind_ids(names, seed=BLIND_SEED, prefix="a"):
    """{name: a-01...}: neutral ids by a seeded shuffle, so labellers never see the tier."""
    order = sorted(names)
    random.Random(seed).shuffle(order)
    return {n: "%s-%02d" % (prefix, i + 1) for i, n in enumerate(order)}


def blind_params(results_dir):
    """(prefix, seed) from the draw.json beside results_dir: Addendum A's when it names neither."""
    p = os.path.join(os.path.dirname(os.path.abspath(results_dir)), "draw.json")
    if not os.path.isfile(p):
        return "a", BLIND_SEED
    with open(p) as f:
        doc = json.load(f)
    if not isinstance(doc, dict):
        raise ValueError("%s: not an object" % p)
    if "prefix" not in doc and "blind_seed" not in doc:
        return "a", BLIND_SEED
    prefix, seed = doc.get("prefix"), doc.get("blind_seed")
    if not isinstance(prefix, str) or not PREFIX.fullmatch(prefix):
        raise ValueError("%s: prefix %r is not a, c or d" % (p, prefix))
    if not isinstance(seed, str) or not re.fullmatch(r"0x[0-9a-f]+", seed):
        raise ValueError("%s: blind_seed %r is not a hex string" % (p, seed))
    return prefix, int(seed, 16)


def high_count(results_dir):
    """HIGH rows from the binary's audits, deduplicated as precision.build_rows does (a parameter
    seen in two roles is one row)."""
    if not os.path.isdir(results_dir):
        return 0
    return sum(1 for r in _precision().build_rows(results_dir) if r["severity"] == "high")


def _tool(fastassert):
    """The fastassert version line, or why this build must not produce numbers."""
    v = subprocess.run([fastassert, "version"], capture_output=True, text=True).stdout.strip()
    return v, build_problem(v)


def main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    if argv[:1] == ["labeller-input"]:
        opts = {"--id-map": None, "--also": None}
        rest = argv[3:]
        while len(rest) >= 2 and rest[0] in opts and opts[rest[0]] is None:
            opts[rest[0]], rest = rest[1], rest[2:]
        id_map, also, argv = opts["--id-map"], opts["--also"], argv[:3] + rest
        if len(argv) != 3:
            sys.stderr.write(__doc__)
            return 2
        try:
            prefix, seed = blind_params(argv[1])
        except ValueError as e:
            print(e, file=sys.stderr)
            return 2
        servers = [d for d in os.listdir(argv[1])  # a server folder holds an audit.json, as build_rows reads it
                   if os.path.isfile(os.path.join(argv[1], d, "audit.json"))]
        wrong = sorted(n for n in servers if not n.startswith(prefix + "-"))
        if wrong:
            print("server folders not named %s-...: %s" % (prefix, " ".join(wrong)), file=sys.stderr)
            return 2
        removed = []
        if also is not None:
            if not os.path.isdir(also):
                print("--also %s is not a folder" % also, file=sys.stderr)
                return 2
        try:
            groups = labeller_input(argv[1], also=also, removed=removed)
        except ValueError as e:
            print("labeller-input: %s" % e, file=sys.stderr)
            return 2
        if id_map:
            ids = blind_ids(servers, seed, prefix)
            for g in groups:
                g["server"] = ids[g["server"]]
            groups.sort(key=lambda g: g["server"])  # stable: row order kept within a server
            with open(id_map, "w") as f:  # private: the labellers never get this file
                m = TIER_IN_NAME.fullmatch
                json.dump({i: {"name": n, "tier": m(n).group(1) if m(n) else ""} for n, i in sorted(ids.items())},
                          f, indent=1, sort_keys=True)
                f.write("\n")
        with open(argv[2], "w") as f:
            for g in groups:
                f.write(json.dumps(g, ensure_ascii=False) + "\n")
        if also is not None:
            with open(os.path.join(os.path.dirname(os.path.abspath(argv[2])), "removed-groups.json"), "w") as f:
                json.dump({"groups": removed}, f, indent=1)  # private, like id-map
                f.write("\n")
        print("%d groups" % len(groups) + (" (%d removed by the fix)" % len(removed) if also is not None else ""))
        return 0
    path = os.path.join(here, "servers.json")
    if "--servers" in argv:
        i = argv.index("--servers")
        if i + 1 >= len(argv):
            sys.stderr.write(__doc__)
            return 2
        path, argv = argv[i + 1], argv[:i] + argv[i + 2:]
    tiers = load_tiers(path)
    errs = _validate_tiers(tiers)
    if errs or not argv or argv[0] == "check":
        for e in errs:
            print(e, file=sys.stderr)
        return 1 if errs else 0
    servers = [x for t in tiers.values() for x in t]
    if argv[0] not in ("run", "swap") or len(argv) < 3:
        sys.stderr.write(__doc__)
        return 2
    fastassert, out_dir = os.path.abspath(argv[1]), os.path.abspath(argv[2])
    if argv[0] == "swap":
        return _swap_main(tiers, fastassert, out_dir)
    smoke = "--smoke" in argv
    only = [a for a in argv[3:] if not a.startswith("--")]
    unknown = sorted(set(only) - {s["name"] for s in servers})
    if unknown:
        print("unknown server(s): %s" % " ".join(unknown), file=sys.stderr)
        return 2
    fa_version, problem = _tool(fastassert)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    docker_host = _docker_host()
    failed = {}
    for s in servers:
        if only and s["name"] not in only:
            continue
        why = run_one(s, fastassert, out_dir, smoke, docker_host, fa_version)
        if why:
            failed[s["name"]] = why
    for n, why in failed.items():
        print("FAILED %s: %s" % (n, why), file=sys.stderr)
    return 1 if failed else 0


def _swap_main(tiers, fastassert, out_dir):
    results, unused = os.path.join(out_dir, "results"), os.path.join(out_dir, "unused")
    for d in (results, unused, os.path.join(out_dir, "swap-log.json")):
        if os.path.exists(d):
            print("%s exists; move it away first" % d, file=sys.stderr)
            return 2
    fa_version, problem = _tool(fastassert)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    docker_host = _docker_host()
    os.makedirs(results)

    def try_one(s):
        why = run_one(s, fastassert, results, False, docker_host, fa_version)
        print("%s: %s" % (s["name"], why or "passed"), file=sys.stderr)
        return why
    longest = max(len(t) for t in tiers.values())  # --per-tier is the only setting (Addendum C: 30)
    log = swap(tiers, try_one, lambda: high_count(results), max_tried=longest, canary=docker_canary)
    for t, lt in log["tiers"].items():
        for n in lt["unused"]:
            os.makedirs(unused, exist_ok=True)
            os.replace(os.path.join(results, n), os.path.join(unused, n))
    log["fastassert"] = fa_version
    log["registry_names"] = {s["name"]: s.get("registry_name") for t in tiers.values() for s in t}
    with open(os.path.join(out_dir, "swap-log.json"), "w") as f:
        json.dump(log, f, indent=1, sort_keys=True)
        f.write("\n")
    for t, lt in log["tiers"].items():
        print("%s: attempted %d, passed %d, used %d%s" % (t, lt["attempted"], lt["passed"], len(lt["used"]),
                                                          "; failures: " + "; ".join("%s (%s)" % tuple(x) for x in lt["failures"])
                                                          if lt["failures"] else ""))
    print("HIGH: %s; stop: %s" % (log["high_count"], log["stop"]))
    if log["infrastructure"]:
        return 3
    return 1 if any(len(lt["used"]) < FIRST_PER_TIER for lt in log["tiers"].values()) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
