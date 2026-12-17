# Lock the full surface of a dispatcher server

Some servers show an agent only a few tools and keep the rest behind a dispatcher. A Python FastMCP server with a capability registry is a common case. It lists `search_capabilities`, `get_capability_schema` and `call_capability`, and the real tools sit in the registry. `fastassert dump` only records what `tools/list` returns. Left alone, the lockfile covers the three meta-tools and none of the tools an agent can actually call.

This guide shows how to lock the whole dispatchable set.

## What SURFACE.progressive-discovery means

`SURFACE.progressive-discovery` (MEDIUM) fires when the listed tools include meta-tools that find, load or call other tools. It matches names such as `search_tools`, `enable_toolset` and `load_*`. It also matches a tool that takes a free-form `tool`, `capability` or `action` name plus an open `arguments` object. The finding says the locked surface may not be what an agent can reach.

It is a prompt to make the lockfile cover the reachable surface. It does not block anything by itself.

## Step 1: declare the discovery mode

In `fastassert.yaml`, say that the dumped server runs with every capability enabled:

```yaml
schemaVersion: 1
discovery: all-enabled
```

This silences `SURFACE.progressive-discovery` when it is set in the base config.

`all-enabled` is a declaration. FastAssert does not check it. `dump --crosscheck` writes the dump to `.fastassert/crosscheck/` so it can be compared with the test helper's surface. Nothing compares the dump with your server's own registry. So `all-enabled` stays a declaration that you back with your own test (step 3).

## Step 2: turn the full registry on for the dumped role

`dump` starts your server with the environment you give each role in `ci.roleEnv`. Use one variable that your server reads to register every capability as a listed tool:

```yaml
schemaVersion: 1
discovery: all-enabled
roles: [admin]
ci:
  roleEnv:
    admin: {APP_ROLE: admin, APP_EXPOSE_ALL: "1"}
```

Put only non-secret switches in `ci.roleEnv`, and pass credentials another way. FastAssert detects a forwarded value in a surface only if it appears there exactly, and a value in `roleEnv` may be a secret.

Your server code decides what `APP_EXPOSE_ALL` does. In a FastMCP server it usually means registering each capability in the registry as its own tool, so `tools/list` returns the full set. Production keeps the dispatcher. Only the dumped process lists everything.

Then dump, write the lockfile and audit. These commands run locally. In CI, `dump` needs `--base`, and `lock --update` is refused (exit 4), because CI never writes the lockfile.

```
fastassert dump --cmd "python -m myserver" --role admin
fastassert lock --update
fastassert audit
```

Without `--role`, `dump` covers `default` (when `roles:` is undeclared or lists it) plus every `ci.roleEnv` role. In CI, `dump` reads `roleEnv` from the base branch config only, so a PR cannot change the environment the gate uses.

## Step 3: pin "full dump equals dispatchable set" with your own test

The lockfile is only as complete as the dump. Add a test to your server's suite that fails when the two drift apart. It runs in your repo and needs nothing from FastAssert.

```python
def test_full_dump_matches_registry():
    registry = set(REGISTRY)  # every capability the dispatcher can call
    listed = set(list_tools_with_all_enabled())  # the same list the dump records
    assert listed - META_TOOLS == registry
```

Two failures it catches:

- A capability is added to the registry but not exposed in the full dump. It would be callable and not locked.
- The full dump lists a tool the dispatcher cannot call. The lockfile would claim a tool that is not real.

Keep `META_TOOLS` to the dispatcher tools only, so the test fails on any other difference.

## Review notes

- A change to `discovery` or to `ci.roleEnv` in a PR is a config change. Review it as you would a lockfile diff, because `discovery: all-enabled` silences a finding.
- `ci.roleEnv` values are recorded only as digests in the config comparison, never in clear.
- The `all-enabled` dump is the surface of a test build. Anything your production server adds beyond the registry is outside the lockfile.
