**Addendum C pre-registration (fresh-seed sample).** Posted before any harness change for this run; every later step follows it, and a deviation is reported as a deviation.


This block is posted verbatim as a cli#21 comment **before any harness change for this run**. All later steps follow it, and a deviation is reported as a deviation.

## Rules and seed

- **Rules under test:** commit `69cad4419d36035f636a72682f7677cd7dbcaabf`.
  - The binary is built from a fresh clone checked out detached at that commit, with a clean tree, and passed to `run-a.sh` as `FASTASSERT`. The clone's source is the local cli checkout, and the harness scripts come from a clean main checkout whose HEAD is logged. Main has moved since (cli#109, 8190551), so main is not built. A worktree build is not used either, because it stamps the main checkout's commit.
  - The run's `swap-log.json` `fastassert` field must equal `fastassert dev (69cad4419d36)` exactly (a dirty build would add `, modified`).
  - The harness scripts (`scripts/precision`) come from main after the harness PR for this run.
  - No rule edit until the result is written up. A later edit needs another fresh seed.
- **Seed:** `0x7b87756f`, the first 8 hex digits of the sha256 of the ASCII bytes `cli#21 addendum C 69cad4419d36035f636a72682f7677cd7dbcaabf`, with single spaces and no newline. Seeds are compared as integers.
- **Frame:**
  - the frozen snapshot (sha256 `42f65576879785e8e49785c4e8e9372c9d6e9fb5957ec2ae05b82190af14995c`);
  - pin date 2026-11-02;
  - `vendors.txt` (sha256 `bed65a83f74653025871f48b03ff9c1c96319df0876b6baa25bdcb56dc65aa65`);
  - tiers large, small and solo;
  - one server per publisher and per GitHub owner.

## Exclusions

The literal lists go into `plans/precision-c/exclusions.json`, built by the harness PR and hashed in a second cli#21 comment before the draw.
- **Held-out:** every server the held-out draw actually examined, meaning every `plans/precision-a/draw.json` `log` entry whose cause is not `tier-full`. That is 180 entries: 30 used and 150 rejected. The 1,671 `tier-full` entries were never examined and stay in the frame, so excluding them would bias it (Gemini). Each excluded name is listed with its publisher, plus its GitHub owner from `resolve-cache.jsonl`.
- **In-sample:** the 10 servers, from an explicit map of names, packages, publishers and GitHub owners written by hand into `exclusions.json`. This includes custom-domain and package-only servers.
- **Packages:** the `(kind, package)` pairs of the in-sample 10 and of the 30 held-out servers that were used.
- Owners are lower-cased. Each exclusion is checked as soon as its value is known, under its own cause, `excluded-prior`: the name and publisher first; the owner as soon as it is known, before the duplicate-owner check; the package once the version is chosen, before the hand-picked check. A server reaching a full tier still reports `tier-full` and is not examined further.
- An excluded publisher or owner skips the rest of that publisher's servers. An excluded name or package skips that server only, and the walk goes on to the publisher's next server.

## Run parameters

| Parameter | Value |
| --- | --- |
| Candidates per tier | 30 (`--per-tier 30`; user, 2026-11-18). Up to 90 candidates; the used count is bounded by the weakest tier (Addendum A passed 5, 5 and 6 per tier at 10 candidates). If the frame yields fewer than 30 for a tier, all it yields are used and the shortfall is reported as a deviation. |
| First servers that must pass per tier | 5 |
| Growth after that | one server per tier at a time |
| Stop | HIGH ≥ 50, or any tier has tried all its candidates; never filled from another tier |
| Short tier | Fewer than 5 passing in a tier means `run-a.sh` exits 1. Labelling does not start until the founder rules, and a short tier is reported as a deviation. |
| Blind ids | `BLIND_SEED = 0x7b87756f`; record names `c-<tier>-N`, blind ids `c-NN`. `resolve --prefix c` writes the prefix and the blind seed into `draw.json`, and the harness reads both from there. |
| HIGH count | deduplicated `build_rows` HIGH rows from the binary's audits |

## Labelling

- Six blind labellers, the same as Addendum A: Claude fable, opus and sonnet, Gemini 4 Carbon via `agy`, GPT via Codex, and Grok via `cursor-agent`.
- The label of record is a consensus of at least 4 of 6 on one label. Anything else is a tie, including 3-3, 3-2-1 and 2-2-2 splits. The founder labels the ties from a list that shows no votes or counts, and that label is reported. **For the verdict, every tie counts as `fp`, whatever the founder chose.**
- Changes to the instructions, the whole list:
  - the server count and pattern count (filled in from a template after the run);
  - the input paths;
  - one rubric line for the new detail `file-name` (a MEDIUM path-unbounded on a `filename`, judged like any path).
- Gemini runs through `agy` (Antigravity), the label of record in Addendum A, and each of the six labellers' model strings is recorded.
- Providers: the user said yes on 2026-11-18 ("Yes, as before").

## Verdict

- **Unit:** HIGH findings, read from each `audit.json` (one per finding). A **pattern** is a labelling group (the `group` id in the labeller input), and every label attaches to a group. Each finding takes the label of its group, so two findings in one group each count.
- **A false positive** is a HIGH finding whose pattern label is not `tp`, so `unsure` counts as `fp` and so does any tie.
- **Coverage:** every HIGH finding must map to a labelled pattern. A missing `fastassert.lock`, or a finding with no label, stops the verdict with an error; it is never scored `fp` silently.
- **Patterns:** a parameter under `oneOf`, `anyOf`, `allOf` or `prefixItems` keeps its branch index in its path, so two branches are two patterns with their own labels.
- **Order, first match wins:**
  1. **FAIL** if any server has more than 3 false-positive HIGH findings.
  2. **TOO-SMALL** if there are fewer than 20 HIGH findings, or fewer than 3 servers with any HIGH finding.
  3. **FAIL** if pooled HIGH precision on findings is under 80% (user, 2026-11-18).
  4. **PASS** otherwise.
- **TOO-SMALL:** the founder decides the tag on the evidence, as on 2026-11-17. No extra seed is drawn unless the founder chooses one.
- **FAIL:** there is no fix-and-remeasure loop. The founder chooses between tagging with the failure written up as a known limit, or a scoped fix plus another fresh seed.
- **Reported in any case**, all from `precision.py verdict` with ties as `fp`, in this order:
  1. the server-level figures (servers with any HIGH, per-server false positives, server-averaged precision);
  2. pooled precision by findings and by patterns (groups), with a 95% Wilson interval (clustered, so read with care);
  3. precision per (rule, detail);
  4. one sensitivity line: pooled precision with the founder's tie labels instead.
- **On weight:** both the per-server line and the 80% pooled floor are the gate. The per-server line alone would pass the held-out sample that led to "Fix first", and could pass at 0% precision.

