**Addendum D pre-registration (fresh-seed sample after the scoped fix).** Posted after the fix (#123) and before the draw. All later steps follow it, and a deviation is reported as a deviation. It is the Addendum C pre-registration (https://github.com/FastAssert/fastassert-mcp-cli/issues/21#issuecomment-6999336233), with the unit fixed by C's second comment (https://github.com/FastAssert/fastassert-mcp-cli/issues/21#issuecomment-7000411221: one HIGH finding is one deduplicated `build_rows` row). Only the changes below apply; anything not named here is unchanged from C.

## Rules, harness and seed

- **Rules and harness under test (the D-commit):** `ed29f591e076999d81fe2e9cfc34a8e74e281f9d`, the squash merge of #123.
  - The binary is built from a fresh clone, checked out detached at that commit, with a clean tree.
  - The harness is main's `scripts/precision`, which must equal the D-commit's. `run-d.sh` refuses to run otherwise.
  - The run is `run-d.sh` (sha256 `7225e8085334ad2d310008bff6bf9174690fa53b4c3e74e8415a33fe045931ad`). It is C's `run-c.sh` with the commit, folder, prefix and seeds changed, and with the harness-equality check in place of C's `def verdict` check.
  - The run's `swap-log.json` `fastassert` field must equal `fastassert dev (ed29f591e076)` exactly.
  - No rule edit until the result is written up. A later edit needs another fresh seed.
- **Pre-fix commit:** `2a24a1e78250f2da67c3c1a3223a1c45129203a1`, main at the #121 merge. Its rules equal the Addendum C rules.
  - It is used only to find the rows the fix removed.
  - **Binaries:** the pre-fix binary is built the same way as the D binary: a fresh clone, detached at this commit, with a clean tree.
    - The pre-fix binary's `version` must print `fastassert dev (2a24a1e78250)` exactly.
    - The binary used for the reproduction check below must print `fastassert dev (ed29f591e076)`.
    - Both version lines are saved with the replay output.
  - **Control:** before it is used on D, the pre-fix binary replays C's 15 saved lockfiles. It must reproduce C's 175 HIGH rows, 156 of them on C's 3D-scene server. A binary that holds the fix cannot do that.
  - **The replay:** D's saved lockfiles (every server folder in `results/`) go through the pre-fix binary with `replay.py --keep` (sha256 `a6de8de4a4f65289cf90a0d93529977b76ca8c021464380ff39c6e9d4b66baed`).
  - **Reproduction check:** a replay through the D-commit binary must reproduce D's own `audit.json` HIGH rows. `replay` must equal `saved` for every server in the replay's output file.
  - **A wrong binary is rebuilt, not used.** If a binary prints the wrong version line, or the pre-fix binary fails the control, it is rebuilt. That happens before any D data is touched.
  - **If a check fails or a tool refuses, labelling does not start.** That covers three cases:
    - the D-commit replay does not reproduce D's audits;
    - the pre-fix replay fails for a server;
    - `labeller-input --also` refuses. One known cause is a HIGH row of D that the pre-fix replay lacks, which the cap of 64 findings per rule and tool can produce.

    The founder rules before any label exists, the ruling is posted on cli#21 first, and it is reported as a deviation.
- **Seed:** `0xb6a5c6f5`, the first 8 hex digits of the sha256 of the ASCII bytes `cli#21 addendum D ed29f591e076999d81fe2e9cfc34a8e74e281f9d`, with single spaces and no newline. Seeds are compared as integers. The blind seed is the same value.
- **Frame:** unchanged from C.
  - the frozen snapshot (sha256 `42f65576879785e8e49785c4e8e9372c9d6e9fb5957ec2ae05b82190af14995c`);
  - pin date 2026-11-02;
  - `vendors.txt` (sha256 `bed65a83f74653025871f48b03ff9c1c96319df0876b6baa25bdcb56dc65aa65`);
  - tiers large, small and solo;
  - one server per publisher and per GitHub owner.

## Exclusions

The file is `plans/precision-d/exclusions.json`, sha256 `e085a340e51ae96fe775b774396eebcbdbda9a0cf8041872b8256104ef0c6702`. It holds 733 names, 618 publishers, 299 owners and 127 packages, and contains all of C's exclusions file. `draw.json`'s `exclusions.sha256` must equal this value.

- **What it holds:**
  - C's exclusions (sha256 `8971c22e8630ab174088ba072a26a6bcc4bfb98d8e1ea9fb0ef98ac1939ababd`), which cover A's examined servers and the in-sample 10;
  - every server C's draw logged that is not `tier-full`, with its name, publisher and GitHub owner from C's resolve cache. The 46 entries described under the deviation below are the exception;
  - the packages of the 90 servers C used.
- **How it was built:** the D-commit's `draw.py exclusions`, with these inputs:
  - `--from`: C's `draw.json` (sha256 `482255e61ce321280b7c28aae16144762fb0e35d5fc312077da05c8dae9bcbd4`) with 46 log entries removed (see the deviation). The result is `c-draw-examined.json` (sha256 `7df250985459edae819d1259177caf1255ca8007b875230731941a39431e9878`). It has 6,657 log entries: 576 that are not `tier-full`, which are excluded, and 6,081 `tier-full`, which are not excluded, as in C.
  - `--cache`: C's `resolve-cache.jsonl` (sha256 `86d6dc8391d710cf4c6f4fbc106adc7d2e59c88ff74aacb72e444263d4bfa97f`).
  - `--in-sample`: C's exclusions file.
- **Deviation from the plan's wording** ("every log entry that is not `tier-full`"):
  - 46 of C's 75 `excluded-prior` entries are left out of `--from`. Their publishers use their own domains, and C never looked them up because they matched C's own exclusions. So their GitHub owners are not in C's cache, and the builder refuses them.
  - All 46 publishers are in C's exclusions file, which D inherits whole, so each of the 46 is still excluded in D.
  - The other 29 `excluded-prior` entries are processed as the plan says.
- **Checks and skips:** the same as C, under the cause `excluded-prior`.

## Run parameters

Unchanged from C, except the prefix:

| Parameter | Value |
| --- | --- |
| Candidates per tier | 30. If the frame yields fewer for a tier, all it yields are used and the shortfall is reported as a deviation. |
| First servers that must pass per tier | 5 |
| Growth after that | one server per tier at a time |
| Stop | HIGH ≥ 50, or any tier has tried all its candidates; never filled from another tier |
| Short tier | Fewer than 5 passing in a tier means `run-a.sh` exits 1. Labelling does not start until the founder rules, and a short tier is reported as a deviation. |
| Blind ids | `BLIND_SEED = 0xb6a5c6f5`. Record names are `d-<tier>-N` and blind ids `d-NN`. `resolve --prefix d` writes the prefix and the blind seed into `draw.json`. |
| HIGH count | deduplicated `build_rows` HIGH rows from the D binary's audits |

## Labelling

- **Labellers:** the same six as C, with these model strings:
  - `claude-fable-5-2`, `claude-opus-5-5` and `claude-sonnet-5-5`, as isolated Claude Code subagents;
  - `gemini-4-carbon-high` through Antigravity (`agy`);
  - `GPT-6-Luna` through Codex. It was Codex's default on 2026-11-30, and it is chosen by name if the default has changed;
  - `grok-4.7-high` through `cursor-agent`.
  - A model its provider no longer serves is replaced by its successor in the same family, and that is reported as a deviation. Each labeller's model string is recorded.
  - **Providers:** the user agreed again on 2026-12-09 to send the input to the Gemini, OpenAI and Cursor/xAI providers.
- **Consensus:** unchanged. The label of record needs at least 4 of 6 votes for one label; anything else is a tie. The founder labels the ties blind, and that label is reported only. **For the verdict, every tie counts against FastAssert, whatever the founder chose.** A tie on one of D's HIGH findings counts as `fp`. A tie on a removed finding counts in gate line 1 as `tp` does.
- **Changes to the instructions, the whole list:**
  - the counts and the input paths;
  - one rubric line, as merged in #123: "**An address inside a document or app.** A parameter that, by its schema and description, addresses only an element inside a document or the app's memory (a scene node, a layer, a DOM node, a JSON key), and is never opened as a file, directory or archive member, is `fp`."
- **Removed rows:**
  - **Definition:** a removed row is a HIGH row of the pre-fix replay with no HIGH row of the same key in D's own audits.
    - Rows are deduplicated as `build_rows` does: one row per server, rule, detail, tool and parameter. The role is part of the key only for the roles rules.
    - A `findings-capped` row is never a removed row.
  - **Labelling:** removed rows are labelled blind with the rest.
    - The labeller input of record is the one the D-commit's `harness.py labeller-input --also <pre-fix replay>` builds. The one `run-a.sh` writes is not used. Both sha256 values are reported.
    - Removed rows are grouped as other rows are, under group ids that never equal a D group, and ordered like other groups. No field marks them.
    - Their ids go only into `removed-groups.json`, which no labeller sees.
    - Labellers are not told that a fix or removed rows exist.
  - **One known and accepted trace:** a removed parameter appears in the input twice, once per rule, when the D binary still reports it under another rule. On C's data that is 18 of 151 rows, as MEDIUM `unconstrained-string`. The same happens when a removed group shares its parameter and schema with a surviving group.

## Verdict

- **Source:** every figure comes from the D-commit's `precision.py verdict <results> <consensus.json> --also <pre-fix replay>`.
- **Unchanged from C:** the unit, the pattern, coverage, and "a false positive is a HIGH finding whose label is not `tp`" (`unsure` and every tie count as `fp`).
  - This applies to D's own HIGH findings. Lines 2 to 5 and every precision figure use only those.
  - Removed findings enter only line 1 and the removed-rows table.
- **Order, first match wins** (line 1 is new):
  1. **FAIL** if any server has more than 3 **removed** findings labelled `tp` or tied, because then the fix hid real files. A removed finding whose label of record is `fp` or `unsure` does not count here.
  2. **FAIL** if any server has more than 3 false-positive HIGH findings.
  3. **TOO-SMALL** if there are fewer than 20 HIGH findings, or fewer than 3 servers with any HIGH finding.
  4. **FAIL** if pooled HIGH precision on findings is under 80%.
  5. **PASS** otherwise.
- **On FAIL or TOO-SMALL:** v0.1 is tagged with the result written up as a known limit. Before the v0.1 tag there is no further scoped fix and no Addendum E.
- **Reported in any case,** all from `verdict`:
  - C's list:
    1. the server-level figures;
    2. pooled precision by findings and by patterns, with a 95% Wilson interval;
    3. precision per (rule, detail);
    4. the sensitivity line with the founder's tie labels.
  - The **removed-rows table:**
    - per server, the removed findings as `tp`, `fp`, `unsure` and `tie`;
    - the number of removed groups;
    - the founder's blind label for each removed tie.

    A removed row labelled `tp` is a false negative of the fix.

## Evidence before the draw (in-sample only, not part of the verdict)

The 40 saved lockfiles from the in-sample, held-out and C runs were replayed:
- **HIGH changes:** the D-commit changes HIGH findings on only one server, C's 3D-scene server, from 156 HIGH to its 5 file paths.
- **Nothing added:** it adds no HIGH finding anywhere. The parameters it moves are still reported by `unconstrained-string`, at MEDIUM or INFO.
- **On C's results:** the pre-fix replay reproduces C's 175 HIGH exactly, and `removed_rows` finds 151 removed rows in 45 groups, all on that server.
