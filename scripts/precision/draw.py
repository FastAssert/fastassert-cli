"""cli#21 Addendum A: a seeded random draw from the frozen MCP Registry snapshot. Standard library
only; run with `python3 -I`.

  draw.py walk    --snapshot <file> --sha256 <hex> --seed 0x42f65576 --out walk.json
  draw.py resolve --walk walk.json --out draw.json [--seed 0x42f65576] [--per-tier 10] [--vendors vendors.txt]
                  [--exclude exclusions.json] [--prefix a|c|d]
  draw.py exclusions --from <prior draw.json> --cache <its resolve-cache.jsonl> --in-sample <map.json> --out <file>

walk reads only the snapshot: the frame is every entry that ships an npm or PyPI package; the
publishers (the name before the first "/", lower-cased) are sorted and shuffled by the seed, and
each publisher's servers are shuffled by "<seed>:<publisher>".

Addendum C: resolve --exclude skips servers an earlier sample examined (cause excluded-prior);
`exclusions` builds that file from the held-out draw (every log entry that is not tier-full) plus a
hand-written in-sample map. --prefix names the records (a-<tier>-N, c-<tier>-N) and draw.json keeps
the prefix and the seed, which the harness uses for the blind ids.

resolve walks the publishers in that order and takes each publisher's first eligible server
until every tier holds --per-tier servers. Every registry, npm, PyPI and GitHub answer is cached
in resolve-cache.jsonl beside --out, so a rerun makes no network call for work already done.
Everything the registry says is untrusted: names, versions, bins and owners are checked with the
harness's patterns before they reach a URL, a command or a record, and the registry name is kept
for the report only.
"""

import configparser
import http.client
import hashlib
import io
import json
import os
import random
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness  # noqa: E402

SEED = 0x42f65576
SNAPSHOT_SHA256 = "42f65576879785e8e49785c4e8e9372c9d6e9fb5957ec2ae05b82190af14995c"
REGISTRY = "https://registry.modelcontextprotocol.io"
ENDPOINT = "/v0/servers/{name}/versions"  # every version of one server, with publishedAt and status
HOSTS = {"registry.modelcontextprotocol.io", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}
MAX_BYTES = 2 << 20
WHEEL_CAP = 25 << 20  # wheels have their own cap (ponytail 2)
TIMEOUT = 20
MIN_INTERVAL = 0.2  # at most 5 requests per second, network and gh together
RETRIES = 5
TIERS = ("large", "small", "solo")
OWNER = re.compile(r"[A-Za-z0-9](?:-?[A-Za-z0-9]){0,38}\Z")
GITHUB_REPO = re.compile(r"https://github\.com/([^/?#]+)/[^?#]*\Z")
DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T")
SPDX = re.compile(r"[A-Za-z0-9.+-]{1,64}( (AND|OR|WITH) [A-Za-z0-9.+-]{1,64}){0,4}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
PRE_RELEASE = re.compile(  # semver suffixes and PEP 440 a/b/rc/dev (optionally after .postN); refused as pre-release
    r"v?[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.+-]+|(\.?post[0-9]*)?[._-]?(a|b|c|rc|alpha|beta|pre|preview|dev)[0-9]*"
    r"([._-]?(post|dev)[0-9]*)*)\Z", re.I)
NPX_FLAGS = {"-y", "--yes"}  # npx's own flag, sometimes filed as a package argument
DUMMY = "dummy-not-a-secret"
LARGE_FOLLOWERS = 1000
# Hand-picked servers that resolve to a registry name (their packages are matched as well).
EXCLUDE_NAMES = {"io.github.github/github-mcp-server", "io.github.grafana/mcp-grafana",
                 "io.github.hashicorp/terraform-mcp-server", "io.github.microsoft/playwright-mcp",
                 "io.github.wonderwhy-er/desktop-commander"}
CAUSES = ("walked", "excluded-prior", "hand-picked", "unresolvable", "bad-owner", "duplicate-owner", "tier-full", "too-new",
          "no-package", "too-large", "bad-name", "pre-release", "runtime-args-only", "needs-extras", "needs-arg",
          "bad-arg", "no-version", "wheel-too-big", "no-bin", "used")  # every server walked ends in exactly one cause
ANNOTATIONS = ("npx-flag-dropped",)  # marks on used records, counted apart so the causes sum to walked
PREFIX = re.compile(r"[acd]\Z")
EXCL_KEYS = ("names", "publishers", "owners", "packages")
NO_PRIOR = {k: frozenset() for k in EXCL_KEYS}
_SKIP_PUBLISHER = "excluded-prior/publisher"  # internal: counted as excluded-prior, then the next publisher
GH_STATUS = re.compile(r"\(HTTP ([0-9]{3})\)")


class NetError(Exception):
    """A transient failure (timeout, 5xx, rate limit after retries): stop, so a rerun resumes."""


def load_snapshot(path, sha256):
    with open(path, "rb") as f:
        raw = f.read()
    got = hashlib.sha256(raw).hexdigest()
    if got != sha256:
        raise ValueError("snapshot sha256 is %s, expected %s" % (got, sha256))
    return json.loads(raw)


def load_vendors(path):
    with open(path) as f:
        return {ln.strip().lower() for ln in f if ln.strip() and not ln.lstrip().startswith("#")}


def publisher_of(name):
    return name.split("/", 1)[0].lower()


def walk(entries, seed):
    frame = sorted(e["name"] for e in entries
                   if isinstance(e.get("name"), str) and {"npm", "pypi"} & set(e.get("stdio_packages") or []))
    by = {}
    for n in frame:
        by.setdefault(publisher_of(n), []).append(n)
    pubs = sorted(by)
    random.Random(seed).shuffle(pubs)
    out = []
    for p in pubs:
        names = sorted(by[p])
        random.Random("%d:%s" % (seed, p)).shuffle(names)
        out.append({"publisher": p, "servers": names})
    return {"seed": hex(seed), "python": sys.version, "frame": "stdio_packages includes npm or pypi",
            "counts": {"entries": len(entries), "in_frame": len(frame), "publishers": len(pubs)},
            "publishers": out}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch_url(url, cap=MAX_BYTES, opener=None):
    """GET url: (status, body or None when over cap, headers). Redirects are not followed. The body is
    read until EOF (one read() may return part of it); a body shorter than its Content-Length is a
    transient NetError, so it is retried and never cached."""
    req = urllib.request.Request(url, headers={"User-Agent": "fastassert-precision-draw", "Accept": "application/json"})
    try:
        with (opener or _OPENER.open)(req, timeout=TIMEOUT) as r:
            chunks, total = [], 0
            while total <= cap:
                b = r.read(min(1 << 16, cap + 1 - total))
                if not b:
                    break
                chunks.append(b)
                total += len(b)
            if total > cap:
                return r.status, None, dict(r.headers)
            body = b"".join(chunks)
            cl = str(r.headers.get("Content-Length") or "")  # HTTPMessage.get ignores case
            if cl.isdigit() and int(cl) != len(body):
                raise NetError("%s: %d of %s bytes" % (url, len(body), cl))
            return r.status, body, dict(r.headers)
    except urllib.error.HTTPError as e:
        try:
            return e.code, b"", dict(e.headers or {})
        finally:
            e.close()
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:  # incl. a cut chunked body
        raise NetError("%s: %s" % (url, e))


def gh_user(owner):
    """`gh api users/<owner>`: (status, {login, type, followers} or None). owner is checked first."""
    if not OWNER.fullmatch(owner):
        raise ValueError("owner %r refused" % owner)
    try:
        p = subprocess.run(["gh", "api", "users/" + owner], capture_output=True, timeout=TIMEOUT)
    except (subprocess.TimeoutExpired, OSError) as e:
        raise NetError("gh users/%s: %s" % (owner, e))
    if p.returncode != 0:
        err = p.stderr[:2000].decode("utf-8", "replace")
        m = GH_STATUS.search(err)  # the status gh prints, never a substring (an owner may contain 404)
        code = int(m.group(1)) if m else None
        if code == 404:
            return 404, None
        if code in (403, 429):
            return 429, None
        raise NetError("gh users/%s: %s" % (owner, err.strip()[:200]))
    if len(p.stdout) > MAX_BYTES:
        return 200, None
    try:
        d = json.loads(p.stdout)
    except ValueError:
        return 200, None
    return 200, {"login": d.get("login"), "type": d.get("type"), "followers": d.get("followers")}


class Net:
    """Cached, rate-limited, bounded access to the four allowed hosts and to `gh api users/`."""

    def __init__(self, cache_path, fetch=fetch_url, gh=gh_user, sleep=time.sleep, clock=time.monotonic):
        self.path, self.fetch, self.gh, self.sleep, self.clock = cache_path, fetch, gh, sleep, clock
        self.cache, self.last, self.requests = {}, None, 0
        if os.path.exists(cache_path):
            with open(cache_path) as f:
                for ln in f:
                    try:
                        d = json.loads(ln)
                        self.cache[d["key"]] = d["value"]
                    except (ValueError, KeyError, TypeError):
                        continue  # a half-written last line (interrupted run): fetched again
        self.fresh_line = True

    def _put(self, key, value):
        self.cache[key] = value
        with open(self.path, "a") as f:
            if self.fresh_line:  # end any half-written line left by an interrupted run
                if f.tell() > 0:
                    with open(self.path, "rb") as r:
                        r.seek(-1, os.SEEK_END)
                        if r.read(1) != b"\n":
                            f.write("\n")
                self.fresh_line = False
            f.write(json.dumps({"key": key, "value": value}, sort_keys=True) + "\n")

    def _pace(self):
        now = self.clock()
        if self.last is not None and now - self.last < MIN_INTERVAL:
            self.sleep(MIN_INTERVAL - (now - self.last))
            now = self.clock()
        self.last = now
        self.requests += 1

    def _retry(self, call, what):
        st = "error"
        for attempt in range(RETRIES):
            self._pace()
            try:
                res = call()
            except NetError:
                if attempt == RETRIES - 1:
                    raise
                self.sleep(min(2 ** attempt, 60))
                continue
            st, hdrs = res[0], (res[2] if len(res) > 2 else {})
            if st not in (403, 429) and st < 500:
                return res
            wait = 2 ** attempt
            ra = str((hdrs or {}).get("Retry-After", ""))
            if ra.isdigit():
                wait = int(ra)
            self.sleep(min(wait, 60))
        raise NetError("%s: still %s after %d tries" % (what, st, RETRIES))

    @staticmethod
    def check_url(url):
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.hostname not in HOSTS or u.username or u.password or u.port:
            raise ValueError("refused url %r" % url)

    def raw(self, key, url, pick, cap=MAX_BYTES):
        """Fetch url once (cached under key); pick(status, body) -> the JSON value to keep. pick may
        raise NetError (a cut or corrupt body): the fetch is retried and nothing is cached."""
        if key in self.cache:
            return self.cache[key]
        self.check_url(url)

        def call():
            st, body, hdrs = self.fetch(url, cap=cap)
            return st, (pick(st, body) if st not in (403, 429) and st < 500 else None), hdrs
        _, value, _ = self._retry(call, url)
        self._put(key, value)
        return value

    def json(self, url, keep=None):
        """(status, parsed JSON or None for non-JSON, over-cap or non-200)."""
        def pick(st, body):
            obj = None
            if st == 200 and body is not None:
                try:
                    obj = json.loads(body)
                except ValueError:
                    raise NetError("%s: a 200 answer that is not JSON (cut?)" % url)
            if obj is not None and keep:
                obj = keep(obj)
            return [st, obj]
        st, obj = self.raw(url, url, pick)
        return st, obj

    def user(self, owner):
        key = "gh:users/" + owner.lower()
        if key not in self.cache:
            if not OWNER.fullmatch(owner):
                raise ValueError("owner %r refused" % owner)
            st, d = self._retry(lambda: self.gh(owner.lower()), "gh users/" + owner)  # logins ignore case
            self._put(key, [st, d])
        return self.cache[key][1]


def _registry_versions(net, name):
    st, d = net.json(REGISTRY + ENDPOINT.format(name=urllib.parse.quote(name, safe="")))
    if st == 200 and d is None:
        return "too-large"  # over MAX_BYTES
    if not isinstance(d, dict) or not isinstance(d.get("servers"), list):
        return None
    out = []
    for v in d["servers"]:
        if not isinstance(v, dict) or not isinstance(v.get("server"), dict):
            continue
        meta = ((v.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {})
        if v["server"].get("name") != name or meta.get("status") != "active":
            continue
        pub = meta.get("publishedAt")
        out.append((pub if isinstance(pub, str) and DATE.match(pub) else None, v["server"]))
    return out


def _package(server):
    """The first npm or PyPI stdio package on the default registry: (kind, package dict) or None."""
    for p in server.get("packages") or []:
        if not isinstance(p, dict):
            continue
        kind = {"npm": "npm", "pypi": "pypi"}.get(p.get("registryType"))
        base = (p.get("registryBaseUrl") or "").rstrip("/")
        tr = (p.get("transport") or {}).get("type", "stdio")
        if kind and tr == "stdio" and base in ("", {"npm": "https://registry.npmjs.org", "pypi": "https://pypi.org"}[kind]):
            return kind, p
    return None


def _valid_pkg(kind, pkg, ver):
    pat, cap = harness.PACKAGE[kind]
    return harness._ok(pat, pkg, cap) and ".." not in pkg and harness.exact_version(ver)


def _npm_url(pkg, ver=None):
    u = "https://registry.npmjs.org/" + urllib.parse.quote(pkg, safe="@")
    return u + "/" + ver if ver else u


def _pypi_url(pkg, ver):
    return "https://pypi.org/pypi/%s/%s/json" % (pkg, ver)


def _package_time(net, kind, pkg, ver):
    """The version's publish time, None when unknown, or "too-large" when the answer is over MAX_BYTES."""
    if kind == "npm":
        st, d = net.json(_npm_url(pkg), keep=lambda d: {"time": {ver: (d.get("time") or {}).get(ver)}})
        t = ((d or {}).get("time") or {}).get(ver)
    else:
        st, d = net.json(_pypi_url(pkg, ver), keep=_keep_pypi)
        t = min((u.get("upload_time_iso_8601") or "~" for u in (d or {}).get("urls") or []), default=None)
    if st == 200 and d is None:
        return "too-large"
    return t if isinstance(t, str) and DATE.match(t) else None


def _keep_npm(d):
    return {k: d.get(k) for k in ("name", "version", "bin", "license", "gitHead")}


def _keep_pypi(d):
    info = d.get("info") or {}
    urls = [{k: u.get(k) for k in ("packagetype", "filename", "url", "size", "upload_time_iso_8601")}
            | {"sha256": (u.get("digests") or {}).get("sha256")} for u in d.get("urls") or [] if isinstance(u, dict)]
    return {"info": {"license_expression": info.get("license_expression")}, "urls": urls}


def _npm_bin(pkg, m):
    short = pkg.split("/")[-1]
    b = m.get("bin")
    if isinstance(b, str) and b:
        return short
    if isinstance(b, dict) and b:
        if len(b) == 1:
            return next(iter(b))
        if short in b:
            return short
    return None


def _norm(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def _wheel_scripts(net, url, sha, size):
    """console_scripts from a wheel on files.pythonhosted.org, checked against its sha256."""
    def pick(st, body):
        if st != 200:
            return None
        if body is None:
            return "too-big"
        if hashlib.sha256(body).hexdigest() != sha:
            raise NetError("%s: sha256 mismatch (cut?)" % url)
        try:
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                eps = [i for i in z.infolist() if re.fullmatch(r"[^/]+\.dist-info/entry_points\.txt", i.filename)]
                if (len(eps) != 1 or eps[0].file_size > 65536
                        or eps[0].compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                    return []  # read(n) bounds the inflate only for stored and deflate entries
                with z.open(eps[0]) as f:  # bounded: the header's size is the publisher's claim
                    raw = f.read(65537)
                if len(raw) > 65536:
                    return []
                text = raw.decode("utf-8", "replace")
        except (zipfile.BadZipFile, OSError, ValueError):
            return None
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str  # keep the script's case
        try:
            cp.read_string(text)
        except configparser.Error:
            return None
        return sorted(cp["console_scripts"]) if cp.has_section("console_scripts") else []
    if (not isinstance(url, str) or not url.startswith("https://files.pythonhosted.org/") or not isinstance(sha, str)
            or not re.fullmatch(r"[0-9a-f]{64}", sha) or not isinstance(size, int)):
        return None
    if size > WHEEL_CAP:
        return "too-big"
    try:
        Net.check_url(url)
    except ValueError:
        return None
    return net.raw("wheel:" + url, url, pick, cap=WHEEL_CAP)


def _pypi_bin(net, pkg, d, hint):
    """(console script or None, cause when None)."""
    wheels = [u for u in (d or {}).get("urls") or [] if u.get("packagetype") == "bdist_wheel"]
    size = lambda u: u.get("size") if isinstance(u.get("size"), int) else 1 << 62
    wheels.sort(key=lambda u: (not str(u.get("filename", "")).endswith("-none-any.whl"), size(u), str(u.get("filename"))))
    if not wheels:
        return None, "no-bin"  # the harness installs wheels only
    scripts = _wheel_scripts(net, wheels[0].get("url"), wheels[0].get("sha256"), wheels[0].get("size"))
    if scripts == "too-big":
        return None, "wheel-too-big"
    if scripts is None:
        return (pkg, None) if hint == "uvx" else (None, "no-bin")  # uvx runs the script named after the package
    if len(scripts) == 1:
        return scripts[0], None
    for s in scripts:
        if _norm(s) == _norm(pkg):
            return s, None
    return None, "no-bin"


def _args(p, kind="npm"):
    """(argv elements, cause or None, npx flag dropped). Every package argument with a fixed value is
    passed; a required one passes its value or default, and one with neither makes the server
    ineligible (needs-arg). runtimeArguments configure npx/uvx, which the harness does not use: a
    subcommand given only there is runtime-args-only, and a --from/--with naming extras (pkg[x]) is
    needs-extras, because the harness installs the bare package. For npm, a positional -y/--yes is
    npx's flag and is dropped; any other argument the harness patterns refuse is bad-arg."""
    for a in p.get("runtimeArguments") or []:
        if (isinstance(a, dict) and a.get("type") == "named" and a.get("name") in ("--from", "--with")
                and "[" in str(a.get("value", ""))):
            return None, "needs-extras", False
    for a in p.get("runtimeArguments") or []:
        if isinstance(a, dict) and a.get("type") == "positional" and a.get("value") is not None:
            return None, "runtime-args-only", False
    out, dropped = [], False
    for a in p.get("packageArguments") or []:
        if not isinstance(a, dict):
            continue
        val = a.get("value")
        if val is None and a.get("isRequired"):
            val = a.get("default")
            if val is None:
                return None, "needs-arg", False
        if val is None:
            continue
        if kind == "npm" and a.get("type") == "positional" and isinstance(val, str) and val in NPX_FLAGS:
            dropped = True
            continue
        if a.get("type") == "named":
            out.append(a.get("name"))
        out.append(val)
    if not all(harness._ok(harness.BIN_ARG, x) and ".." not in x for x in out):
        return None, "bad-arg", False
    return out, None, dropped


def _env(p):
    """(env with dummy values, number of names skipped)."""
    env, skipped = {}, 0
    for e in p.get("environmentVariables") or []:
        n = e.get("name") if isinstance(e, dict) else None
        if harness._ok(harness.ENV_NAME, n) and n not in harness.RESERVED and not harness.ENV_REFUSED.fullmatch(n):
            env[n] = DUMMY
        else:
            skipped += 1
    return env, skipped


def _owner(publisher, server):
    """(owner, why-not): io.github.<owner>, else the GitHub owner of the repository URL."""
    if publisher.startswith("io.github."):
        return publisher[len("io.github."):], None
    url = ((server or {}).get("repository") or {}).get("url")
    m = GITHUB_REPO.fullmatch(url) if isinstance(url, str) else None
    return (m.group(1), None) if m else (None, "unresolvable")


def _tier(net, owner, publisher, vendors):
    if owner.lower() in vendors or publisher in vendors:
        return "large"
    u = net.user(owner)
    if not u:
        return None
    if u.get("type") == "User":
        return "solo"
    if u.get("type") == "Organization":
        f = u.get("followers")
        return "large" if isinstance(f, int) and f >= LARGE_FOLLOWERS else "small"
    return None


def _claim(net, owner, publisher, vendors, used_owners, full, prior=NO_PRIOR):
    """(tier, None) for an owner the draw may use, or (tier or None, cause)."""
    if not OWNER.fullmatch(owner):
        return None, "bad-owner"
    if owner.lower() in prior["owners"]:
        return None, _SKIP_PUBLISHER
    tier = _tier(net, owner, publisher, vendors)
    if tier is None:
        return None, "unresolvable"
    if owner.lower() in used_owners:
        return tier, "duplicate-owner"
    if tier in full:
        return tier, "tier-full"
    return tier, None


def _try(net, name, publisher, vendors, exclude, packages, used_owners, full, pin_date, prior=NO_PRIOR):
    """One server: (outcome, tier or None, record fields or None). Each prior exclusion is checked as
    soon as its value is known: name and publisher, then the owner, then the package."""
    if publisher.lower() in prior["publishers"]:
        return _SKIP_PUBLISHER, None, None
    if name in prior["names"]:
        return "excluded-prior", None, None
    if name in exclude:
        return "hand-picked", None, None
    tier = None
    owner, _ = _owner(publisher, None)
    if owner is not None:  # io.github: owner and tier come before any registry call
        tier, why = _claim(net, owner, publisher, vendors, used_owners, full, prior)
        if why:
            return why, tier, None
    versions = _registry_versions(net, name)
    if versions == "too-large":
        return "too-large", tier, None
    if not versions:
        return "unresolvable", tier, None
    if owner is None:
        latest = max(versions, key=lambda v: v[0] or "")[1]
        owner, _ = _owner(publisher, latest)
        if owner is None:
            if publisher not in vendors:
                return "unresolvable", None, None
            owner, tier = publisher, "large"
            if owner in used_owners:
                return "duplicate-owner", tier, None
            if tier in full:
                return "tier-full", tier, None
        else:
            tier, why = _claim(net, owner, publisher, vendors, used_owners, full, prior)
            if why:
                return why, tier, None
    # The newest active version published on or before the pin date.
    cands = sorted(versions, key=lambda v: v[0] or "", reverse=True)
    chosen, too_large = None, False
    for pub, server in cands:
        pk = _package(server)
        if pub is None and pk and _valid_pkg(pk[0], pk[1].get("identifier"), pk[1].get("version")):
            pub = _package_time(net, pk[0], pk[1]["identifier"], pk[1]["version"])
            if pub == "too-large":
                pub, too_large = None, True
        if pub is not None and pub[:10] <= pin_date:
            chosen = server
            break
    if chosen is None:
        return ("too-large" if too_large else "too-new"), tier, None
    pk = _package(chosen)
    if pk is None:
        return "no-package", tier, None
    kind, p = pk
    pkg, ver = p.get("identifier"), p.get("version")
    if isinstance(ver, str) and PRE_RELEASE.fullmatch(ver):
        return "pre-release", tier, None
    if not _valid_pkg(kind, pkg, ver):
        return "bad-name", tier, None
    if (kind, pkg) in prior["packages"]:
        return "excluded-prior", tier, None
    if (kind, pkg) in packages:
        return "hand-picked", tier, None
    args, why, dropped = _args(p, kind)
    if why:
        return why, tier, None
    spdx, commit = "NOASSERTION", "unknown"
    if kind == "npm":
        st, m = net.json(_npm_url(pkg, ver), keep=_keep_npm)
        if st != 200 or not isinstance(m, dict) or m.get("version") != ver:
            return ("too-large" if st == 200 and m is None else "no-version"), tier, None
        cmd, why = _npm_bin(pkg, m), "no-bin"
        if isinstance(m.get("license"), str) and SPDX.fullmatch(m["license"]):
            spdx = m["license"]
        if isinstance(m.get("gitHead"), str) and COMMIT.fullmatch(m["gitHead"]):
            commit = m["gitHead"]
    else:
        st, d = net.json(_pypi_url(pkg, ver), keep=_keep_pypi)
        if st != 200 or not isinstance(d, dict):
            return ("too-large" if st == 200 else "no-version"), tier, None
        cmd, why = _pypi_bin(net, pkg, d, p.get("runtimeHint"))
        lic = ((d or {}).get("info") or {}).get("license_expression")
        if isinstance(lic, str) and SPDX.fullmatch(lic):
            spdx = lic
    if not cmd or not harness._ok(harness.BIN, cmd):
        return why or "no-bin", tier, None
    env, skipped = _env(p)
    rec = {"spdx": spdx, "source_commit": commit, "install": {"kind": kind, "package": pkg, "version": ver},
           "bin": [cmd] + args, "env": env, "roles": {"default": []}, "expected_min_tools": {"default": 1}}
    if dropped:
        rec["npx_flag_dropped"] = True
    if harness.validate([dict(rec, name="a-check-1")]):
        return "bad-name", tier, None
    return "used", tier, (owner.lower(), rec, skipped)


def resolve(walk_doc, net, vendors, exclude, packages, per_tier=10, pin_date=harness.PIN_DATE, tiers=TIERS,
            prior=NO_PRIOR, prefix="a"):
    picked = {t: [] for t in tiers}
    counts = {t: {c: 0 for c in CAUSES} for t in tiers + ("none",)}
    pubs_by = {t: {c: set() for c in CAUSES} for t in tiers + ("none",)}
    marks = {t: {a: set() for a in ANNOTATIONS} for t in tiers + ("none",)}  # (server, publisher) pairs
    used_owners, log, env_skipped = set(), [], 0
    for pub in walk_doc["publishers"]:
        full = {t for t in tiers if len(picked[t]) >= per_tier}
        if len(full) == len(tiers):
            break
        full |= set(TIERS) - set(tiers)
        for name in pub["servers"]:
            outcome, tier, got = _try(net, name, pub["publisher"], vendors, exclude, packages, used_owners, full, pin_date,
                                      prior)
            skip_pub = outcome == _SKIP_PUBLISHER
            if skip_pub:
                outcome = "excluded-prior"
            t = tier if tier in counts else "none"
            for k in ("walked", outcome):
                counts[t][k] += 1
                pubs_by[t][k].add(pub["publisher"])
            log.append({"publisher": pub["publisher"], "server": name, "tier": tier, "outcome": outcome})
            if got:
                owner, rec, skipped = got
                env_skipped += skipped
                log[-1]["env_skipped"] = skipped
                if rec.get("npx_flag_dropped"):
                    marks[t]["npx-flag-dropped"].add((name, pub["publisher"]))
                used_owners.add(owner)
                rec = dict({"name": "%s-%s-%d" % (prefix, tier, len(picked[tier]) + 1)}, **rec, registry_name=name)
                picked[tier].append(rec)
                log[-1]["record"] = rec["name"]
                break
            if skip_pub:
                break  # an excluded publisher or owner: the next publisher, whatever the domain
            if outcome in ("bad-owner", "duplicate-owner", "tier-full") and pub["publisher"].startswith("io.github."):
                break  # the same for every server of this publisher
    return {"seed": walk_doc.get("seed"), "prefix": prefix, "snapshot_sha256": walk_doc.get("snapshot_sha256"), "python": sys.version,
            "pin_date": pin_date, "endpoint": ENDPOINT, "per_tier": per_tier, "tiers": picked, "counts": counts,
            "publisher_counts": {t: {c: len(v) for c, v in by.items()} for t, by in pubs_by.items()},
            "annotations": {t: {a: [len(v), len({p for _, p in v})] for a, v in m.items()} for t, m in marks.items()},
            "env_skipped": env_skipped, "log": log}


class Usage(Exception):
    """A refused command line or input file: exit 2 and write nothing."""


REQUIRED = object()


def _parse(argv, spec):
    """Strict --flag value pairs: every flag known and given once, every value present and not a flag,
    no stray word; spec maps each flag to its default or REQUIRED."""
    got, i = {}, 0
    while i < len(argv):
        flag = argv[i]
        if flag not in spec:
            raise Usage("unknown argument %r" % flag)
        if flag in got:
            raise Usage("%s given twice" % flag)
        if i + 1 >= len(argv) or argv[i + 1].startswith("-") or argv[i + 1] == "":
            raise Usage("%s needs a value" % flag)
        got[flag] = argv[i + 1]
        i += 2
    for flag, default in spec.items():
        if flag not in got:
            if default is REQUIRED:
                raise Usage("%s is required" % flag)
            got[flag] = default
    return got


def _seed(v):
    """A non-negative integer seed from a string such as 0x7b87756f."""
    if not isinstance(v, str) or isinstance(v, bool):
        raise Usage("seed %r is not a string" % (v,))
    try:
        n = int(v, 0)
    except ValueError:
        raise Usage("seed %r does not parse" % v)
    if n < 0:
        raise Usage("seed %r is negative" % v)
    return n


def _names(doc, key):
    v = doc[key]
    if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
        raise ValueError("%s: not a list of non-empty strings" % key)
    return v


def _check_exclusions(doc):
    """{names, publishers, owners, packages} as sets; publishers and owners lower-cased."""
    if not isinstance(doc, dict) or sorted(doc) != sorted(EXCL_KEYS):
        raise ValueError("exclusions need exactly the keys %s" % ", ".join(EXCL_KEYS))
    names, pubs, owners = _names(doc, "names"), _names(doc, "publishers"), _names(doc, "owners")
    if not names:
        raise ValueError("exclusions hold no names")
    pk = doc["packages"]
    if not isinstance(pk, list) or not all(isinstance(p, list) and len(p) == 2 and p[0] in ("npm", "pypi")
                                           and isinstance(p[1], str) and p[1] for p in pk):
        raise ValueError("packages: not a list of [npm|pypi, package] pairs")
    return {"names": set(names), "publishers": {p.lower() for p in pubs}, "owners": {o.lower() for o in owners},
            "packages": {(k, p) for k, p in pk}}


def load_exclusions(path, with_sha=False):
    """The checked exclusions; with_sha, also the sha256 of the very bytes parsed."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
        doc = json.loads(raw)
    except (OSError, ValueError, RecursionError) as e:
        raise ValueError("%s: %s" % (path, e))
    ex = _check_exclusions(doc)
    return (ex, hashlib.sha256(raw).hexdigest()) if with_sha else ex


class _Offline:
    """A fetch for reading resolve-cache.jsonl only: anything not cached is unknown."""

    def __call__(self, url, cap=None):
        raise NetError("not cached: %s" % url)


def build_exclusions(prior_draw, cache_path, in_sample):
    """Every server the prior draw examined (log entries that are not tier-full): its name, its
    publisher, its owner (io.github.<owner>, or the cached registry answer's GitHub repository) and
    the packages of the servers it used; merged with the in-sample map."""
    if not os.path.isfile(cache_path):
        raise ValueError("no cache file %s" % cache_path)
    net = Net(cache_path, fetch=_Offline(), gh=_Offline(), sleep=lambda s: None)
    names, pubs, owners = set(in_sample["names"]), set(in_sample["publishers"]), set(in_sample["owners"])
    packages = set(in_sample["packages"])
    for e in prior_draw.get("log", []):
        if e.get("outcome") == "tier-full":
            continue
        name, pub = e["server"], e["publisher"].lower()
        names.add(name)
        pubs.add(pub)
        owner, _ = _owner(pub, None)
        if owner is None:
            try:
                versions = _registry_versions(net, name)
            except NetError:
                raise ValueError("%s is not in the cache, so its owner is unknown" % name)
            if versions and versions != "too-large":
                owner, _ = _owner(pub, max(versions, key=lambda v: v[0] or "")[1])
        if owner:
            owners.add(owner.lower())
    for recs in (prior_draw.get("tiers") or {}).values():
        for r in recs:
            packages.add((r["install"]["kind"], r["install"]["package"]))
    return {"names": sorted(names), "publishers": sorted(pubs), "owners": sorted(owners),
            "packages": sorted([k, p] for k, p in packages)}


def _hand_picked(here):
    with open(os.path.join(here, "servers.json")) as f:
        return {(s["install"]["kind"], s["install"]["package"]) for s in json.load(f)["servers"]}


def _write(path, doc):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def main(argv):
    try:
        return _main(argv)
    except Usage as e:
        print("refused: %s" % e, file=sys.stderr)
        sys.stderr.write(__doc__)
        return 2


def _main(argv):
    here = os.path.dirname(os.path.abspath(__file__))
    cmd, rest = argv[:1], argv[1:]
    if cmd == ["walk"]:
        a = _parse(rest, {"--snapshot": REQUIRED, "--out": REQUIRED, "--sha256": SNAPSHOT_SHA256, "--seed": hex(SEED)})
        seed = _seed(a["--seed"])
        try:
            entries = load_snapshot(a["--snapshot"], a["--sha256"])
        except ValueError as e:
            print(e, file=sys.stderr)
            return 1
        doc = walk(entries, seed)
        doc["snapshot_sha256"] = a["--sha256"]
        _write(a["--out"], doc)
        print("walk: %(entries)d entries, %(in_frame)d in frame, %(publishers)d publishers" % doc["counts"])
        return 0
    if cmd == ["exclusions"]:
        a = _parse(rest, {"--from": REQUIRED, "--cache": REQUIRED, "--in-sample": REQUIRED, "--out": REQUIRED})
        try:
            in_sample = load_exclusions(a["--in-sample"])
            with open(a["--from"]) as f:
                prior_draw = json.load(f)
            if not isinstance(prior_draw, dict) or not isinstance(prior_draw.get("log"), list):
                raise ValueError("%s: no log" % a["--from"])
            doc = build_exclusions(prior_draw, a["--cache"], in_sample)
            _check_exclusions(doc)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise Usage(str(e))
        _write(a["--out"], doc)
        with open(a["--out"], "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        print("exclusions: %s; sha256 %s" % (" ".join("%s=%d" % (k, len(doc[k])) for k in EXCL_KEYS), sha))
        return 0
    if cmd == ["resolve"]:
        a = _parse(rest, {"--walk": REQUIRED, "--out": REQUIRED, "--seed": hex(SEED), "--per-tier": "10",
                          "--vendors": os.path.join(here, "vendors.txt"), "--exclude": None, "--prefix": "a"})
        seed = _seed(a["--seed"])
        if not re.fullmatch(r"[1-9][0-9]{0,5}", a["--per-tier"]):
            raise Usage("--per-tier %r is not a positive integer" % a["--per-tier"])
        if not PREFIX.fullmatch(a["--prefix"]):
            raise Usage("--prefix must be a, c or d")
        prior, excl_sha = NO_PRIOR, None
        if a["--exclude"] is not None:
            try:
                prior, excl_sha = load_exclusions(a["--exclude"], with_sha=True)
            except ValueError as e:
                raise Usage(str(e))
        out = a["--out"]
        try:
            with open(a["--walk"]) as f:
                wd = json.load(f)
        except (OSError, ValueError) as e:
            raise Usage("walk: %s" % e)
        if not isinstance(wd, dict) or not isinstance(wd.get("publishers"), list) or not all(
                isinstance(p, dict) and isinstance(p.get("publisher"), str) and isinstance(p.get("servers"), list)
                and all(isinstance(n, str) for n in p["servers"]) for p in wd["publishers"]):
            raise Usage("walk: not a walk.json (publishers with servers)")
        if _seed(wd.get("seed")) != seed or wd.get("snapshot_sha256") != SNAPSHOT_SHA256:
            print("walk seed %r / snapshot %r are not %s / %s" % (wd.get("seed"), wd.get("snapshot_sha256"),
                                                                hex(seed), SNAPSHOT_SHA256), file=sys.stderr)
            return 2
        vpath = a["--vendors"]
        try:
            with open(vpath, "rb") as f:
                vsha = hashlib.sha256(f.read()).hexdigest()
        except OSError as e:
            raise Usage("vendors: %s" % e)
        print("vendors.txt sha256 %s" % vsha)
        net = Net(os.path.join(os.path.dirname(os.path.abspath(out)), "resolve-cache.jsonl"))
        try:
            doc = resolve(wd, net, load_vendors(vpath), EXCLUDE_NAMES, _hand_picked(here),
                          per_tier=int(a["--per-tier"]), prior=prior, prefix=a["--prefix"])
        except NetError as e:
            print("network: %s (rerun to resume from the cache)" % e, file=sys.stderr)
            return 3
        doc["vendors_sha256"] = vsha
        doc["blind_seed"] = hex(seed)
        if excl_sha:
            doc["exclusions"] = {"sha256": excl_sha,
                                 "excluded": sum(c["excluded-prior"] for c in doc["counts"].values())}
        _write(out, doc)
        for t in TIERS + ("none",):
            pc = doc["publisher_counts"][t]
            print("%s: %s %s" % (t, "%d/%d" % (len(doc["tiers"][t]), doc["per_tier"]) if t in doc["tiers"] else "-",
                                 " ".join("%s=%d/%d" % (k, v, pc[k]) for k, v in doc["counts"][t].items() if v)))
        print("annotations (servers/publishers): " + " ".join(
            "%s:%s=%d/%d" % (t, a_, *v) for t, m in doc["annotations"].items() for a_, v in m.items() if v[0]))
        print("(cause=servers/publishers) env names skipped: %d; network requests this run: %d"
              % (doc["env_skipped"], net.requests))
        return 0 if all(len(doc["tiers"][t]) >= doc["per_tier"] for t in TIERS) else 1
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
