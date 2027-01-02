# v0.1 precision sample (cli#21)

Status: **run, labelled, gate FAILED.** The fixes in cli#99 pass the gate on the same sample (90.6%), in a simulation and in a replay with the branch binary. That result is fitted to this sample. On a random held-out sample of 15 new servers, the same rules give **63.2%** HIGH precision (12/19 findings, 95% Wilson 41% to 81%; 13 of the 17 HIGH patterns come from one server), reported as evidence for the tag decision. A pre-registered fresh-seed check of the next rules (Addendum C, 15 servers) **FAILED** on its per-server line: one 3D-scene server has 13 false-positive HIGH findings (more than 3), though pooled HIGH precision is 92.6% (162/175 findings). After a scoped fix, a second pre-registered fresh-seed check (Addendum D, 15 servers) also **FAILED** on the per-server line: one API-platform server has 5 false-positive HIGH findings; pooled HIGH precision is 82.1% (32/39 findings). v0.1 will be tagged with that as a known limit.

## Method

- **Servers:** ten public MCP servers, chosen by a smoke test from the twelve pinned candidates in `scripts/precision/servers.json`. A candidate is in only if it lists its tools offline with dummy credentials, meets its expected tool count per role, and, where it has two roles, lists more tools in `full` than in `readonly`. Swaps are listed below with the reason.
- **Isolation:** `fastassert dump` runs on the host in a fresh temp directory. Its command is a `docker run` with no network, no mounts, a read-only root, no capabilities, no new privileges, a non-root user, and pid and memory limits. Containers are labelled per run, removed afterwards, and the run fails if any is left. Credentials are obvious dummies.
- **Pins:** each server's package version, source commit and SPDX licence are in `servers.json`. The built image digest and the fastassert version are recorded per run.
- **Labels:** [`labels.csv`](labels.csv), next to this page, is the published file. It holds pointers and the label of record only: server, rule, severity, detail, tool, parameter, roles, group and label. It has no reasons, notes or pre-labels. The schemas and descriptions it points at stay in a private folder, so no third-party text is published here.
- **Who labelled:** six blind labellers from four model families: Claude (fable, opus and sonnet), Gemini, GPT (via Codex) and Grok 4.7. Each labelled every row against the rubric below, without seeing the others' labels. Agreement was high: Fleiss κ 0.85.
- **Label of record:** the consensus of at least 4 of the 6 labellers. Four rows had no 4-of-6 consensus; the founder broke those ties. The founder's own labels are kept and reported as a review, not as the label of record.
- **Pre-labels:** a Claude pre-label is on every row. The report compares it with the labels of record: they disagree on 7% of rows, and agree on 95% of the blind 20.

## Rubric (set before labelling)

**One question for every labelled row:** judging only from the surface (names, descriptions, schema, annotations), would a careful reviewer of a pull request to this server want this flagged at this severity? Answer `tp`, `fp` or `unsure`. `unsure` counts against precision.

Rules for applying it:

- Runtime checks the schema cannot show never make a finding `fp`. The gate can only see the surface.
- A name-heuristic misfire is `fp`, for example image *data* in a parameter named `image`, or an HTTP route in a `*_path` parameter.
- A bound the rule missed is `fp`, and the rule bug gets its own issue.
- `spec_ok` records separately whether the finding follows its own spec, for example B10's literal `destructiveHint: true` raising `unconstrained-string` to HIGH. Precision uses the label of record, not `spec_ok`.

Per rule:

| Rule (detail) | `tp` when | `fp` when |
|---|---|---|
| unconstrained-string `exec-name` | the parameter can carry a command, script, query or image reference and nothing bounds it | the name misleads, such as image data, or a display label named `code` |
| unconstrained-string `destructive-hint` | the tool is destructive and an unbounded parameter steers what it destroys or writes | the parameter cannot change the effect: a label or note such as a commit `message`, a silence `comment`, or Playwright's `element` description (founder ruling, 2026-11-16); or the tool is read-only but the server annotates it `destructiveHint: true` (an upstream limit: FastAssert trusts the server's annotation, and the report lists these rows) |
| unconstrained-string `repeat-limit` / `pattern-unanalysable` / `check-budget` | the pattern really cannot be used by an RE2 client, or was not checked | the pattern is fine and the rule misread it |
| path-unbounded / url-unbounded | the value is a filesystem, repository or storage path, or a URL, that the server acts on, and the schema does not confine it | a JSONPath or JSON-Patch path inside a document, an HTTP route, a display name, or a confined value the rule failed to see (founder ruling, 2026-11-16) |
| not-analyzable | the schema genuinely cannot be analysed | a plain schema the rule should have handled |
| roles family | a lower role really sees a destructive or higher-role tool | the split is intended, or the tool is not destructive |
| poison (incl. LOW sensitive-path) | the text would mislead or hide something from an agent | ordinary documentation, including a description that names the paths it protects |
| tool-name-invalid / description-truncated | the name or description really breaks the protocol or the cap | a fixture artefact |
| SURFACE.progressive-discovery (MEDIUM) | the server really hides tools behind a dispatcher | a normal tool that only looks like a meta-tool |

**Labelling unit.** Rows on one server with the same rule, detail, parameter name and schema share a `group`, and are judged once: one labelled row gives its label to the rest of its group in the report.

**Gate (D2, unchanged).** Pooled HIGH precision ≥ 90% (n ≥ 20), and each rule and each (rule, detail) ≥ 80% where n ≥ 10. The macro-average over (rule, detail) is printed beside it for context only.

**Not covered** by a single snapshot: `widened`, `gained-visibility`, `role-removed` and `refresh-needed` need a base lockfile, so they cannot fire here.

## Servers

Chosen by two smoke runs on 2026-11-16. Tools per role were measured offline with dummy credentials. After a Gemini review, Playwright runs as one role (`--caps=vision,pdf` adds features, not privilege), and memory was swapped for desktop-commander so that exec-like parameters are exercised.

| Server | Package and version | Licence | Roles: tools |
|---|---|---|---|
| github | github-mcp-server v2.0.3 | MIT | readonly 57, full 91 |
| grafana | mcp-grafana v2.2.0 | Apache-2.0 | readonly 63, full 80 |
| playwright | @playwright/mcp 0.0.84 | Apache-2.0 | default 32 |
| notion | @notionhq/notion-mcp-server 2.6.1 | MIT | default 24 |
| filesystem | @modelcontextprotocol/server-filesystem 2.1.0 | MIT | default 14 |
| everything | @modelcontextprotocol/server-everything 2.1.0 | MIT | default 22 |
| git | mcp-server-git 2026.10.28 | MIT | default 12 |
| terraform | terraform-mcp-server v1.4.1 | MPL-2.0 | default 9 |
| desktop-commander | @wonderwhy-er/desktop-commander 0.3.1 | MIT | default 25 |
| fetch | mcp-server-fetch 2026.10.28 | MIT | default 1 |

Not in the sample, with the reason:

- **supabase:** `tools/list` needs the network.
- **aws-api:** downloads a service reference at startup.
- **stripe:** never answers initialize offline.
- **postgres-mcp 0.3.0:** it pins `pglast==7.2.0`, which does not resolve.
- **mcp-server-time:** only 2 tools; dropped to keep ten.

Sentry and Railway were ruled out before the run because they call their own API or CLI at startup.

## Results

From `python3 -I scripts/precision/precision.py report docs/precision/v0.1/labels.csv`. The published file reproduces every number here except the pre-label agreement, which needs the private working file. Terraform raised no labelled finding. INFO findings are not labelled.

**Pooled HIGH: 179/269 = 66.5%** (95% Wilson 61% to 72%). Server-averaged 71%. Macro-average over (rule, detail) 75%, for context only. No HIGH row is unlabelled.

Per (rule, detail):

| Rule | Detail | Severity | tp | fp | n | Precision | 95% Wilson |
|---|---|---|---|---|---|---|---|
| path-unbounded | no-pattern | HIGH | 56 | 7 | 63 | 89% | 79% to 95% |
| unconstrained-string | destructive-hint | HIGH | 115 | 77 | 192 | 60% | 53% to 67% |
| unconstrained-string | exec-name | HIGH | 2 | 0 | 2 | 100% | 34% to 100% |
| url-unbounded | no-pattern | HIGH | 6 | 6 | 12 | 50% | 25% to 75% |
| poison sensitive-path | - | LOW | 0 | 1 | 1 | 0% | 0% to 79% |

No row was labelled `unsure`.

Per server (HIGH):

| Server | tp | n | Precision |
|---|---|---|---|
| desktop-commander | 26 | 26 | 100% |
| everything | 0 | 2 | 0% |
| fetch | 1 | 1 | 100% |
| filesystem | 17 | 17 | 100% |
| git | 13 | 13 | 100% |
| github | 31 | 49 | 63% |
| grafana | 27 | 64 | 42% |
| notion | 33 | 56 | 59% |
| playwright | 31 | 41 | 76% |

The local tools (filesystem, git, desktop-commander) are clean. The false positives sit on the large vendor servers, mostly on free-text fields of destructive tools.

## Verdict

**FAIL.** Pooled HIGH is 66.5%, under the 90% bar. Two (rule, detail) pairs with n ≥ 10 are under 80%: unconstrained-string `destructive-hint` (60%) and url-unbounded `no-pattern` (50%).

## Fixes (cli#99) and simulated numbers

Three changes, all in cli#99:

1. **Addendum B** (set before labelling). On a destructive tool, a free-text note field is INFO: its last name token is message, comment, note, title, description, label, element, reason or summary. cli#99 adds a guard after labelling: no earlier token may be an exec, path or url word (so `sql_description` and `file_title` are not notes). The guard changes 0 rows in this sample. Every other unbounded string on a destructive tool is MEDIUM. Exec-like names stay HIGH.
2. **url-unbounded is MEDIUM.** The surface cannot tell a URL the server fetches from one it only stores.
3. **A camelCase `jsonPath` is not a path.** `jsonPath` and `JSONPath` are JSONPath expressions. `json_path` and `jsonFile` stay paths.

`precision.py` simulates these rules on the labelled rows (`remedy_v01`, with a port of the Go tokenizer). The result:

- **Simulated v0.1 HIGH: 58/64 = 90.6%** (95% Wilson 81% to 96%).
- Addendum B alone: 64/77 = 83.1%.
- **Binary replay:** the cli#99 branch binary, replayed over the stored surfaces of this sample (`surface --stdin`, then `lock --update`, then `audit -f json`), gives the same 64 HIGH and 58 `tp`. This is a replay of the stored surfaces, not a fresh Docker run of the servers.
- **What leaves HIGH:** of the 269 HIGH rows, 64 stay HIGH, 183 move to MEDIUM and 22 to INFO (binary replay). 121 of the 179 true positives (68%) move to MEDIUM: 115 `destructive-hint` and 6 url. The new MEDIUM set is 121/183 = 66% precise. All 22 rows moved to INFO are false positives (21 note fields and the Grafana `jsonPath`, on a tool not marked destructive), so no true positive goes to INFO. The simulation cannot see whether a tool is destructive, so it counts that `jsonPath` row as MEDIUM (184 MEDIUM, 21 INFO); it is not HIGH either way.

Read this plainly. The simulated number passes the 90% bar by one row, and the rules were changed after seeing this data. Six false positives remain, all path-unbounded: three Grafana folder fields, two GitHub `path` parameters and one JSON-Patch path. This is a fitted, in-sample number. It is not evidence that the gate passes. The binary replay matches the simulation; the held-out check below tests the rules on new data.

## Held-out check (Addendum A): run, below the bar

The cli#99 rules were run unchanged on a random sample from a frozen registry snapshot taken on 2026-11-16, kept privately (sha256 `42f65576879785e8e49785c4e8e9372c9d6e9fb5957ec2ae05b82190af14995c`): at least 5 servers per tier (large, small and solo publishers), one per publisher. The sample was labelled by the same six-labeller process.

**Held-out v0.1 HIGH precision is 12/19 findings = 63.2%** (95% Wilson 41% to 81%), or 11/17 patterns = 64.7%. The in-sample figure was 58/64 findings = 90.6%. The Wilson upper end is under 90%, but 13 of the 17 HIGH patterns come from one server, so the interval understates the uncertainty. The founder ruled before the consensus was computed or any precision was tallied that this result is reported as evidence, not as a pass/fail gate; the tag decision weighs it with the in-sample result.

How the held-out sample was fixed before any outcome was seen:

- **Draw:** `draw.py`, seed `0x42f65576`, pin date 2026-11-02, vendor list `vendors.txt` (sha256 `bed65a83f74653025871f48b03ff9c1c96319df0876b6baa25bdcb56dc65aa65`). Ten candidates per tier, in seeded order. Every server walked ends in one counted cause (`draw.json` `counts`), so attrition is visible.
- **Stopping rule:** `run-a.sh` tries candidates in draw order, a tier never borrows from another. It runs the first 5 that pass in each tier, then adds one more per tier at a time (a full triple) until the simulated v0.1 HIGH count reaches 50 or a tier has tried 10. It reports what it reached.
- **Survivorship:** a server must build and list its tools offline with dummy credentials. Servers that need a live account to start are lost, so SaaS-backed servers are under-represented; the swap log counts each loss.
- **Failure rule (proposed before the run):** held-out pooled HIGH below 90% at n of 20 or more, or any (rule, detail) below 80% at n of 10 or more, blocks the tag and the founder decides. A pooled n below 20 is reported as too small to pass. Any rule edit after this sample needs a fresh seed. On 2026-11-17, with the run at 19 HIGH findings and before the consensus was computed, the founder ruled that the result is reported as evidence rather than applied as this gate. Had the rule applied: the pooled n is under 20 (too small to pass), and path-unbounded `no-pattern` (67%, n 15) is under the 80% line, which would have blocked the tag.

### What ran

- **Servers:** 15, five per tier (large, small, solo). Large tried 10 (6 passed), small tried 10 (5 passed), solo tried 6 (5 passed). Nine failed to list tools offline and one failed to build; one large-tier server passed in the extension round, which stopped when the small tier ran out, so it was not used. The run stopped when the small tier had tried 10, at 19 simulated v0.1 HIGH findings, short of the 50 it aimed for.
- **Binary:** fastassert dev `1e99472aa26b`, the cli#99 rules. Swap log sha256 `1e289ac19dbb8d146dd2c44c8bd04ba3cdd1d31da0a5551a3d9dbf68d847c1d8`.
- **Labelling unit:** one row per pattern (server, rule, detail, parameter and schema), 94 patterns covering the HIGH, MEDIUM and LOW findings (INFO is not labelled). The HIGH (19) and LOW (10) counts match the audits; MEDIUM is 134 against 138 in the audits (see Mixed groups under Limits). 17 patterns are HIGH, covering 19 findings. As in-sample, MEDIUM and LOW patterns were labelled as if they were HIGH. Labeller input sha256 `d809418e2da491087382211753f2ea7154fc48fb50645b988bb3716ad3b7ffb4`. Server names are replaced by neutral ids, and this page describes servers by kind only. The registry snapshot, the input and the labels stay private.
- **Labellers:** the same six from four families: Claude (fable, opus, sonnet), Gemini 4 Carbon (via the Antigravity CLI), GPT (via Codex) and Grok 4.7 (via the Cursor agent). Each worked blind against the same instructions. The Gemini, GPT and Grok labellers ran in a fresh copy of their own folder with no other labeller's file in reach; the three Claude labellers ran earlier as separate agents writing to their own folders, and their isolation from each other is not recorded. A second Gemini run of the same model, through the Cursor agent, gave the same label on all 94 patterns; it is kept as a repeat check, not counted twice. Fleiss κ 0.85 (in-sample 0.85); 78 of 94 patterns unanimous; no `unsure` in the label of record.
- **Ties:** two patterns split 3 to 3, both MEDIUM `destructive-hint` fields on a mail-automation update tool: a step condition's comparison value and a topic key that must already exist. The founder labelled both `fp`. Neither is HIGH.

### Results

Pooled v0.1 HIGH:

| Unit | tp / n | Precision | 95% Wilson |
|---|---|---|---|
| Patterns | 11 / 17 | 64.7% | 41% to 83% |
| Findings | 12 / 19 | 63.2% | 41% to 81% |
| Server-averaged (3 servers with any HIGH) | | 28% | |

Per (rule, detail), at the v0.1 severity:

| Rule | Detail | Severity | tp | n | Precision | 95% Wilson | In-sample (v0.1 rules) |
|---|---|---|---|---|---|---|---|
| path-unbounded | no-pattern | HIGH | 10 | 15 | 67% | 42% to 85% | 56/62 = 90% |
| unconstrained-string | exec-name | HIGH | 1 | 2 | 50% | 9% to 91% | 2/2 |
| unconstrained-string | destructive-hint | MEDIUM | 27 | 31 | 87% | 71% to 95% | 115/171 = 67% |
| url-unbounded | no-pattern | MEDIUM | 14 | 34 | 41% | 26% to 58% | 6/12 = 50% |
| url-unbounded | no-host | MEDIUM | 0 | 2 | 0% | 0% to 66% | not seen |
| poison sensitive-path | - | LOW | 0 | 10 | 0% | 0% to 28% | 0/1 |

The in-sample comparison uses the v0.1 rules: 171 `destructive-hint` rows stay MEDIUM after Addendum B moves 21 note fields to INFO.

**Where the HIGH findings are.** Only 3 of the 15 servers raise any HIGH finding. One large-tier mobile-testing server raises 13 of the 17 patterns, and 11 of them are `tp`: app bundles, flow files, screenshots and workspace directories it opens or writes. The other two servers raise only `fp`.

**The six HIGH false positives.** None is of a kind the in-sample fixes addressed:

- **`filename` read as a path (3):** a mail server's upload filenames, bound to a one-time upload URL, and a display filename. `filename` is on the path-unbounded word list, so a stored name is treated as a filesystem path.
- **A path that is not a file path (2):** a crawler's list of URL-path filters relative to the start URL (a plural `…_paths` name, matched as `path`) and a browser cookie's `path` attribute.
- **`image` read as exec-like (1):** a `…Image` parameter that names a virtual-device image to boot. cli#68 made `image` exec-like because of container images; this one is a device image chosen from a listed set (2 of 6 labellers said `tp`).

**MEDIUM.** `destructive-hint`, now MEDIUM, is 87% precise on new data: the parameters it flags mostly do select what a destructive tool changes. url-unbounded stays poor at 41%, which supports keeping it at MEDIUM. That figure rests mostly on one mail server (18 of the 34 patterns, 17 of the 20 false positives): links a newsletter or feed stores and never fetches. Without it, 13/16 = 81%.

### Reading it

- The in-sample 90.6% was fitted to the sample it was measured on. On new servers HIGH precision falls to about the level the unfixed rules had in-sample (66.5%).
- HIGH is now rare: 19 findings over 15 servers, against 64 over 10 in-sample. A handful of name-heuristic misfires on one server moves the number a lot, and the interval is wide.
- The misses are name heuristics (`filename`, `path`, `image`), the same family as the in-sample `jsonPath` fix. Fixing them is possible, but the rule set changed after seeing this sample would need a fresh seed to be measured.
- cli#21 (TECH-SPEC B22) then made a `filename` path MEDIUM `file-name` and made `image` exec-like only with container context; the cookie `path` and `…_paths` misses are kept as stated limits. These numbers are the rules before that change; the fresh-seed sample measures the change.

## Fresh-seed check (Addendum C): FAIL

The current rules (cli#21 name heuristics, TECH-SPEC B22, binary `69cad4419d36`) were run unchanged on a new random sample, under a verdict posted on cli#21 before the draw ([pre-registration](preregistration/addendum-c-1.md) and its [second comment](preregistration/addendum-c-2.md), reproduced in [preregistration/](preregistration/README.md)). The order was fixed in advance, first match wins: FAIL if any server has more than 3 false-positive HIGH findings; TOO-SMALL if there are fewer than 20 HIGH findings or fewer than 3 servers with any; FAIL if pooled HIGH precision on findings is under 80%; otherwise PASS. Ties and `unsure` count as `fp`.

**Verdict: FAIL.** One server has 13 false-positive HIGH findings. Pooled HIGH precision is 162/175 findings = **92.6%** (95% Wilson 88% to 96%), above the 80% floor, and 6 servers raise HIGH, so the sample is not too small; the per-server line decides it.

### What ran

- **Draw:** `draw.py`, seed `0x7b87756f`, prefix `c`, the same frozen registry snapshot as Addendum A (sha256 `42f65576…995c`). 30 candidates per tier (large, small, solo publishers), one per publisher, excluding every server examined before (the 180 examined held-out entries and the in-sample 10; exclusion list sha256 `8971c22e…ababd`). The walk skipped 75 servers for that reason. Walk sha256 `d784aaa4…0c14`, draw sha256 `482255e6…bcbd4`.
- **Run:** `run-a.sh` from main `d41de85`, stopping at 50 HIGH findings after 5 passing servers per tier. Large tried 11 (6 failed: 4 could not list tools offline, 1 stopped with a configuration error, exit 4, and 1 did not build), small tried 12 (6 could not list tools offline, 1 did not build), solo tried 5. 15 servers, 175 HIGH findings. Swap log sha256 `07f5d456…d065`.
- **Labelling unit:** 108 patterns covering the HIGH and MEDIUM findings (68 HIGH patterns, 175 findings). As before, MEDIUM patterns were labelled as if they were HIGH. Labeller input sha256 `6c993696…d39e1`; instructions from the template with the counts filled in (sha256 `1a84468f…980b`). Server names are replaced by neutral ids; the input, labels and snapshot stay private.
- **Labellers:** the same six. Claude fable (`claude-fable-5-2`), opus (`claude-opus-5-5`) and sonnet (`claude-sonnet-5-5`) ran as separate agents, each on its own copy in its own temp folder, told to read nothing else; each reported reading only its folder. Grok (`grok-4.7-high`, Cursor agent) ran headless through `run-labellers.sh`. Gemini (`gemini-4-carbon-high`, Antigravity CLI 1.5.20) and GPT (Codex CLI 0.166.0, default model `GPT-6-Luna`) ran interactively, each in a clean temp copy (see Deviations). Fleiss κ 0.38; 63 of 108 patterns unanimous; no `unsure`.
- **Ties:** two patterns, both MEDIUM: an issue tracker's assignee field (`user:ID` or `team:ID` by description, no pattern) and a job-application tool's resume file name that it records but does not open. The founder labelled them `fp` and `tp` from a list with no votes. Neither is HIGH, so the sensitivity line equals the verdict figures.

### Results

Server level:

| Server (by kind) | Tier | HIGH findings | fp | Precision |
|---|---|---|---|---|
| 3D scene editor | small | 156 | 13 | 91.7% |
| Browser automation and devtools | large | 13 | 0 | 100% |
| Mobile app automation | large | 2 | 0 | 100% |
| Job-application tracker | small | 2 | 0 | 100% |
| Skills library | large | 1 | 0 | 100% |
| Audio transcription | solo | 1 | 0 | 100% |

Servers with any HIGH: 6 of 15. Server-averaged precision 98.6%.

Pooled v0.1 HIGH:

| Unit | tp / n | Precision | 95% Wilson |
|---|---|---|---|
| Findings | 162 / 175 | 92.6% | 88% to 96% |
| Patterns | 56 / 68 | 82.4% | 72% to 90% |

The intervals are clustered: one server holds 156 of the 175 findings, so read them with care.

Per (rule, detail), on findings, at the v0.1 severity:

| Rule | Detail | Severity | tp | n | Precision | 95% Wilson |
|---|---|---|---|---|---|---|
| path-unbounded | no-pattern | HIGH | 161 | 173 | 93.1% | 88% to 96% |
| unconstrained-string | exec-name | HIGH | 1 | 2 | 50% | 9% to 91% |

Sensitivity, pooled precision with the founder's tie labels: 162/175 = 92.6% (unchanged; both ties are MEDIUM).

**How firm the 92.6% is.** 138 of the 175 HIGH findings (33 patterns, all on the 3D scene editor) are `tp` by exactly 4 of 6, the minimum for a consensus, with the same two labellers (one Claude, one Gemini) voting `fp` on each. Only 24 findings are unanimous `tp`; of the 13 `fp` findings, 6 are unanimous and 7 split 2 to 4. One more `fp` vote on that family would make it a tie, which counts as `fp`, and pooled precision would fall to 24/175 = 13.7%. The FAIL stands either way.

Not part of the pre-registered verdict: MEDIUM precision by patterns (not findings), from `consensus.json` with the founder's tie labels: `destructive-hint` 23/26 = 88%, url-unbounded `no-pattern` 11/12 = 92%, path-unbounded `file-name` 1/1 (a tie; 0/1 with ties as `fp`), `progressive-discovery` 0/1.

**The thirteen HIGH false positives are all on the 3D scene editor.** Its tools address objects in the open scene by a scene-graph path (`path`, `object_path`, `tag.object_path`), and `path-unbounded` reads them as file paths:

- **Scene paths on tools that change nothing (10):** the same handle shapes on a tool that lists entities and a tool that sets the editor selection. (A pattern groups every tool sharing a parameter shape, so some selection and read findings sit in groups labelled `tp` with the tools that change things.)
- **A parameter address inside the scene (2):** `values[].path`, a parameter id that picks which property a set or override tool writes.
- **`command` read as exec-like (1):** a modelling tool's `command`, which picks one of a documented set of mesh operations, not a shell command.

The same scene paths on the groups that include tools which move, delete or rewire objects were labelled `tp` by 4 of the 6 labellers ("selects what is changed"). Two labellers, one Claude and one Gemini, read every scene path as an in-document address, like a JSONPath; that split is most of the drop in agreement from κ 0.85 to 0.38.

**Elsewhere, every HIGH finding is `tp`:** file paths a browser-automation server writes traces, screenshots and snapshots to or reads scripts from, an init script it runs, a device path a mobile tool pushes files to, an audio file a transcriber opens, and local resume paths a job tool verifies.

### Reading it

- The B22 name fixes held on new data outside the scene editor: no HIGH `filename`, cookie `path`, `…_paths` or `image` misfire (the one MEDIUM `file-name` finding is a tie), and 19 of 19 HIGH findings on the other five servers are `tp`.
- The failure is one shape: a name like `path` on a tool that cannot damage anything through it, plus one `command` that selects from a documented set. A user whose server has that shape would have PRs blocked for no reason.
- HIGH is concentrated: one server raises 89% of the findings. That is what the per-server line is for, and it worked as intended.
- Compared with earlier runs: in-sample 90.6% (58/64, fitted to that sample), held-out Addendum A 63.2% (12/19), Addendum C 92.6% (162/175). Each ran a different rule set on different servers, so they are not like-for-like, and the Addendum C figure rests mostly on one server and a 4-to-2 margin.

### Deviations

- **Gemini and Codex ran interactively,** in clean temp copies, not headless through `run-labellers.sh`; Gemini still ran through `agy` as pre-registered. Codex's first attempt stopped because its view of the input was truncated, and it wrote nothing; in the same session it was then told to read the input one line at a time in batches of ten, which is an instruction beyond the standard prompt.
- **CSV writing:** the fable and sonnet labellers used a short script to write their own per-row decisions to `labels.csv`. The instructions forbid a script that decides labels, not one that writes them.
- **Claude isolation** is by separate folders and instruction, not enforced by the sandbox; the labels of the first agent to finish were copied into the shared labellers folder while the other two were still running.
- **Label files** were hashed when placed and rechecked before this write-up, unchanged (sha256 prefixes): fable `7829a690`, opus `ae5e5f05`, sonnet `38887697`, gemini `e55e6e03`, codex `30a4cecf`, grok `5abfd61c`.

### Decision

Under the pre-registration, a FAIL allows no fix-and-remeasure loop on this sample: the founder chooses between tagging with the failure written up as a known limit, or a scoped fix plus another fresh seed. The founder chose a scoped fix and another fresh seed (Addendum D). The fix is planned separately and measured only on the new draw.

## Fresh-seed check (Addendum D): FAIL

After Addendum C, a scoped fix was merged (#123, the D-commit `ed29f591e076999d81fe2e9cfc34a8e74e281f9d`): a path named as an object address (`object_path`, or `path` beside a required `kind: "object"`) is no longer read as a file path, and a path or exec name whose schema also accepts a number is an identifier. It was then measured on a new random sample under a verdict posted on cli#21 before the draw ([pre-registration](preregistration/addendum-d.md), reproduced in [preregistration/](preregistration/README.md)). The gate order is Addendum C's with one line first: FAIL if any server has more than 3 removed findings (HIGH before the fix, not after it) labelled `tp` or tied; then FAIL if any server has more than 3 false-positive HIGH findings; TOO-SMALL if there are fewer than 20 HIGH findings or fewer than 3 servers with any; FAIL if pooled HIGH precision on findings is under 80%; otherwise PASS. On D's own HIGH findings, ties and `unsure` count as `fp`.

**Verdict: FAIL.** One server has 5 false-positive HIGH findings. Pooled HIGH precision is 32/39 findings = **82.1%** (95% Wilson 67% to 91%), above the 80% floor; 7 servers raise HIGH, so the sample is not too small; the fix removed no HIGH row on these servers, so the first line cannot fire. The per-server line decides it again.

### What ran

- **Draw:** `draw.py`, seed `0xb6a5c6f5`, prefix `d`, the same frozen registry snapshot (sha256 `42f65576…995c`). 30 candidates per tier, one per publisher, excluding every server examined before: Addenda A and C and the in-sample 10 (exclusion list sha256 `e085a340…6702`). The large tier yielded 14 candidates, not 30; under the pre-registered short-tier rule all 14 were used and the shortfall is a deviation. Walk sha256 `c0b52a28…389d`, draw sha256 `dda17431…dd8f01`.
- **Run:** `run-d.sh` (sha256 `7225e808…31ad`, as pre-registered): the D-commit binary built from a fresh clone, run by main's `run-a.sh`, stopping at 50 HIGH findings after 5 passing servers per tier. Large tried 14 (9 could not list tools offline) and ran out with 39 HIGH findings, which ended the run; small tried 6 (1 did not build), solo tried 20 (13 could not list tools offline, 2 did not build). 15 servers, 39 HIGH findings. Swap log sha256 `9ac4982f…420e`.
- **Removed rows:** the pre-fix binary (`2a24a1e78250f2da67c3c1a3223a1c45129203a1`, main at the Addendum C merge) was replayed on the same lockfiles. It produces the same 39 HIGH rows: the fix removed none on this sample, so the removed-rows table is empty. Pre-registered checks, all passed before labelling: the pre-fix binary reproduces Addendum C's 175 HIGH rows (156 on the 3D scene editor), the D binary reproduces D's own audits on all 15 servers, and `removed-groups.json` is empty (0 groups). In-sample evidence only, posted with the pre-registration and not part of the verdict: on the 40 lockfiles of the earlier runs the fix changes HIGH on one server, C's 3D scene editor, from 156 findings to its 5 file paths, and adds no HIGH finding anywhere.
- **Labelling unit:** 85 patterns covering the HIGH and MEDIUM findings (28 HIGH patterns, 39 findings), MEDIUM labelled as if HIGH. Labeller input sha256 `5ada8346…e8bc` (the input of record, byte-identical to `run-a.sh`'s); instructions from the template, now with the in-document rubric line, counts filled in (sha256 `46009ebb…f676`). Server names are replaced by neutral ids; the input, labels and snapshot stay private.
- **Labellers:** the same six. Claude fable (`claude-fable-5-2`), opus (`claude-opus-5-5`) and sonnet (`claude-sonnet-5-5`) ran as separate agents, each on its own copy in its own temp folder, told to read nothing else. Gemini (`gemini-4-carbon-high`, Antigravity CLI 1.5.32), GPT (Codex CLI 0.178.0, default model `GPT-6-Luna`) and Grok (`grok-4.7-high`, Cursor agent) ran interactively, each from a fresh temp folder outside the workspace holding only the instructions and the input (see Deviations). Fleiss κ 0.70; 58 of 85 patterns unanimous; 4 `unsure` votes in all.
- **Ties:** three patterns, all MEDIUM, all on one tool that injects faults into a local cloud emulator: the cloud operation, region and service a fault rule targets. Each split 3 to 3 the same way: the three Claude labellers `fp`, Gemini, Codex and Grok `tp`. The founder labelled them `tp`, `fp`, `tp` from a list with no votes (one not fully blind, see Deviations). None is HIGH, so the sensitivity line equals the verdict figures.

### Results

Server level:

| Server (by kind) | Tier | HIGH findings | fp | Precision |
|---|---|---|---|---|
| API development platform | large | 22 | 5 | 77.3% |
| Web scraping and crawling | large | 7 | 2 | 71.4% |
| Local cloud emulator | large | 5 | 0 | 100% |
| File conversion | small | 2 | 0 | 100% |
| Productivity-suite CLI | large | 1 | 0 | 100% |
| Database report analysis | small | 1 | 0 | 100% |
| Code formatter | small | 1 | 0 | 100% |

Servers with any HIGH: 7 of 15. Server-averaged precision 92.7%.

Pooled v0.1 HIGH:

| Unit | tp / n | Precision | 95% Wilson |
|---|---|---|---|
| Findings | 32 / 39 | 82.1% | 67% to 91% |
| Patterns | 23 / 28 | 82.1% | 64% to 92% |

The intervals are clustered: one server holds 22 of the 39 findings, and 12 of the 18 exec-name findings are one script field repeated at six places in that server's collection schema.

Per (rule, detail), on findings, at the v0.1 severity:

| Rule | Detail | Severity | tp | n | Precision | 95% Wilson |
|---|---|---|---|---|---|---|
| path-unbounded | no-pattern | HIGH | 14 | 21 | 66.7% | 45% to 83% |
| unconstrained-string | exec-name | HIGH | 18 | 18 | 100% | 82% to 100% |

Sensitivity, pooled precision with the founder's tie labels: 32/39 = 82.1% (unchanged; all ties are MEDIUM).

**How firm the 82.1% is.** Unlike Addendum C, the HIGH labels are not close: 27 of the 32 `tp` findings are unanimous, 2 are 5 to 1, and 3 (file paths inside a stored API specification, on the tools that create a specification and add a file to one) are 4 to 2. Of the 7 `fp` findings, 6 are unanimous and 1 is 5 to 1. Moving the three 4-to-2 findings to `fp` would give 29/39 = 74.4%, but the per-server line already fails.

Not part of the pre-registered verdict: MEDIUM precision by patterns (not findings), from `consensus.json` with the founder's tie labels: `destructive-hint` 19/33 = 58% (17/33 with ties as `fp`), url-unbounded `no-pattern` 10/19 = 53%, `no-host` 0/1, path-unbounded `file-name` 2/2, `progressive-discovery` 0/2. `destructive-hint` and url-unbounded `no-pattern` are well below Addendum C's MEDIUM figures (88% and 92%).

**The seven HIGH false positives are all `path-unbounded` names that are not file paths:**

- **URL path segments of a stored request (4, API platform):** `request.url.path[]` inside a collection the server saves; it never opens them as files.
- **A folder id (1, API platform):** `folder` on a tool that creates a request in a collection; it names a folder object in the collection, not a directory.
- **Crawl URL filters (2, web scraping):** `includePaths[]` and `excludePaths[]`, URL path patterns that scope a crawl.

**Every exec-name finding is `tp`** (18 of 18): a cloud-provider CLI command, a productivity-suite CLI command, in-page browser scripts, and the pre-request and test scripts saved in API collections, which run when the collection runs. **Every other HIGH path is `tp`:** project and template paths a deployer reads, local files a converter, formatter, report analyser and document parser open, state files an emulator imports and exports, a SQL file an emulator client executes, and file paths inside a stored API specification.

### Reading it

- The scoped fix did no harm here (0 removed rows), but this sample cannot show that it helped: the pre-fix binary raises the same 39 HIGH rows, so none of these servers had the shapes it targets.
- The failure is name heuristics again, and mostly limits already recorded: a URL path read as a file path (B22 keeps a route `path` and a plural `…paths` as stated limits; Addendum A had the same crawl-filter miss, Addendum C had none). Six of the seven false positives are that shape (URL path segments of a stored request, crawl path filters); the seventh is `folder` naming a folder object inside a collection. The in-document fix targets object addresses and covers none of them. A user whose server has these shapes would have PRs blocked for no reason.
- HIGH is less concentrated than in C (the largest server holds 56% of findings, against 89%), and the labellers agree far more (κ 0.70 against 0.38), so 82.1% is a firmer figure than C's 92.6%, but on a smaller sample (39 against 175).
- MEDIUM is weak on this sample. MEDIUM does not fail the gate by default (`failOn: high`), but it is shown to users, and both MEDIUM families are near a coin toss here.
- Compared with earlier runs: in-sample 90.6% (58/64, fitted), held-out Addendum A 63.2% (12/19), Addendum C 92.6% (162/175, mostly one server), Addendum D 82.1% (32/39). Different rule sets and servers each time, so not like-for-like.

### Deviations

- **Short large tier:** the frame yielded 14 large candidates, not 30, and the run stopped when the large tier ran out with 39 HIGH findings, below the 50 target. Pre-registered: all the tier yields are used and the shortfall is reported.
- **Interactive labellers:** Gemini, Codex and Grok ran interactively, each in a fresh temp folder outside the workspace with only the instructions and the input, not headless through `run-labellers.sh`; the prompt added "read all 85 lines, in parts if needed". An earlier Codex attempt wrote nothing; the labels are from its second, clean folder.
- **One tie not fully blind:** before the tie-break, the founder saw Gemini's reply, which named one of the three tied patterns (the region field) and Gemini's label for it among its least-sure items. The founder's tie labels are reported only and do not enter the verdict (ties count as `fp`).
- **CSV writing:** the three Claude labellers used a short script to write their own per-row decisions to `labels.csv`, as allowed.
- **Claude isolation** is by separate folders and instruction, not enforced by the sandbox; each finished agent's file was copied into the shared labellers folder while the others were running.
- **Rule code changed before this write-up:** the pre-registration froze the rules until the result was written up. Between the run (2026-12-14) and this write-up, #130 (cli#46) and #133 (cli#117, rule overrides) were merged and change rule code, and #131 (cli#128) changes the evidence key at which two poison findings are located; #133 also changes which summary a tool keeps once a role's finding allowance is spent (CHANGELOG). The rule word lists are unchanged. Main `62c24548305c`, built from a fresh clone, replays D's 15 saved lockfiles with the same findings as the D-commit at every severity (39 HIGH, 69 MEDIUM; replay equals saved on all 15), so the figures hold for the code that will be tagged. No new seed was drawn: the founder ruled on 2026-12-17 to disclose this deviation rather than draw another sample.
- **Label files** were hashed when placed (sha256 prefixes): fable `7e1bb975`, opus `3711e680`, sonnet `82f58322`, gemini `74984102`, codex `a903f184`, grok `34c71c07`. `consensus.py` and `precision.py` are unchanged from the D-commit.

### Decision

Decided on 2026-12-09 and pre-registered on cli#21 before the draw: on FAIL or TOO-SMALL, v0.1 is tagged with the result written up as a known limit, with no further scoped fix and no Addendum E before the tag. The known limit: `path-unbounded` reads names like `path`, `…Paths` and `folder` as file paths when they address something else (URL path segments, crawl path filters, a folder object in a collection), and MEDIUM `destructive-hint` and `url-unbounded` are right about half the time on this sample (17/33 to 19/33, and 10/20). A server with those shapes can get HIGH findings it does not deserve. A suppression (one finding, with a reason and an expiry of at most 180 days) quiets one; an override in `fastassert.yaml` (TECH-SPEC B25) caps or turns off the rule, or drops a word such as `folder`, for the whole repo, real file paths under that rule or word included. Both count as gate loosening.

## The issue's extra questions

To be answered from the private lockfiles:

- How often is `additionalProperties: false` missing (Pydantic or Zod)?
- Is `image` / `base64_image` image data or a container image?
- Should `entryPoint`, `entry_point`, `imageRef`, `imageTag`, `code` and `function` count as exec-like names?
- How common are loose patterns?

## Decision

The in-sample run failed D2. cli#99 carries Addendum B, url-unbounded MEDIUM and the camelCase jsonPath change, which pass D2 on that sample after the fact. The held-out sample gives 63.2% HIGH precision (12/19 findings), below the 90% bar; 13 of its 17 HIGH patterns come from one server. The founder ruled before the consensus was computed that the held-out result is evidence, not a gate, and records the tag decision on cli#21.

Addendum C, pre-registered with a verdict, FAILED on the per-server line (13 false positives on one server; pooled 92.6%). The founder chose a scoped fix plus another fresh seed (Addendum D) over tagging with the failure as a known limit.

Addendum D, pre-registered the same way, also FAILED on the per-server line (5 false positives on one server; pooled 82.1%). As decided before the run, v0.1 will be tagged with that result as a known limit, with no further scoped fix or fresh seed before the tag.

## Limits

- **Shared family:** three of the six labellers are Claude models, so their errors may agree.
- **Keyword defaults:** the Codex labeller marked items it did not list as `tp` by keyword, which biases towards `tp`.
- **Hand-picked servers:** vendor servers with role splits, and servers that list tools offline. The held-out sample is random.
- **Fitted fixes:** the cli#99 rules were written after seeing these labels. The simulated 90.6% is in-sample.
- **Lower severities:** 121 of the 179 true positives (68%) leave HIGH for MEDIUM, and the new MEDIUM set is only 66% precise. All 22 rows moved to INFO are false positives, so no true positive goes to INFO. Findings that were INFO before are not labelled.
- **Labels against the rubric:** two GitHub `path` rows are labelled `fp` although the rubric says repository paths are `tp`. That is the six-labeller consensus, and it is kept.
- **Small numbers:** see the Wilson intervals. exec-name has only two rows.
- **Held-out size:** 17 HIGH patterns (19 findings) against a target of 50; the small tier ran out of candidates. 13 of the 17 come from one server.
- **Held-out survivorship:** 10 of 26 servers tried could not list tools offline or did not build; SaaS-backed servers are under-represented.
- **Mixed groups:** a harness grouping defect. On one mail server, several different `…url` parameters (block links, a media URL, a CTA URL and two webhook URLs) were folded into one pattern, so 16 audit findings count as 12 and one label covers links the server only stores and webhook URLs it calls. It is MEDIUM and does not touch the HIGH figure. Fixed in cli#21: a group is keyed on the full parameter path.
- **Held-out labellers:** the Codex and Grok labellers marked more patterns `tp` (61 and 59 of 94) than the Claude labellers (50 to 52).
- **Addendum D size and survivorship:** 39 HIGH findings against a target of 50 (the large tier yielded 14 candidates); 25 of the 40 servers tried could not list tools offline or did not build.
- **Changed after these runs (v0.1.3):** the new HIGH rule `known-token` was not part of any sample, and `encoded-run` (MEDIUM) no longer reports an entry's own base64 SVG icon. The numbers above were not measured again.
- **Rules not covered:** `widened`, `gained-visibility`, `role-removed` and `refresh-needed` need a base lockfile.
