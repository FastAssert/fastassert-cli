**Addendum C, second pre-registration comment (before the draw).** It adds to https://github.com/FastAssert/fastassert-mcp-cli/issues/21#issuecomment-6999336233 and changes none of it.

- **Exclusions file:** `plans/precision-c/exclusions.json`, sha256 `8971c22e8630ab174088ba072a26a6bcc4bfb98d8e1ea9fb0ef98ac1939ababd` (184 names, 151 publishers, 74 owners, 37 packages).
  - It was built by `draw.py exclusions` from the held-out draw's examined entries (every log entry that is not `tier-full`) and the hand-written in-sample map.
  - It holds the in-sample 10's registry names, `io.github` publishers, owners (github, grafana, hashicorp, microsoft, wonderwhy-er, makenotion, modelcontextprotocol) and npm/PyPI packages.
  - `draw.json` must record this sha256.
- **Counting unit, stated before any data:** a HIGH finding is one deduplicated row, as `precision.py build_rows` builds it, one per (server, rule, detail, tool, parameter). This is the unit of the HIGH count and of the held-out 12/19. `precision.py verdict` also counts the raw HIGH findings in each `audit.json` and stops if the two counts differ, so a difference is reported before anything is scored.
- **Labeller models:** Gemini runs headless through `agy`, and each labeller's model string is recorded in its `model.txt`.
