# Pre-registrations of the precision sample

The precision report ([REPORT.md](../REPORT.md)) was run under verdict rules posted on issue cli#21 before each draw. That issue is on the pre-launch tracker, which stayed private when this repository was published: GitHub cannot move an issue from a private repository to a public one. The three comments are reproduced here byte for byte.

| File | Comment | Posted (UTC) | sha256 of the comment body |
| --- | --- | --- | --- |
| [addendum-c-1.md](addendum-c-1.md) | 6999336233 | 2026-11-19 04:04:55 | `e9b3aa497fd4b81460cf54aa5fd460c57022ee0e015994f80be5c9200382156a` |
| [addendum-c-2.md](addendum-c-2.md) | 7000411221 | 2026-11-19 05:13:41 | `f78d0fbfd2eb7ac0df4a7c61d12e14ff05265dc88188305c1e06e43da94d66ca` |
| [addendum-d.md](addendum-d.md) | 7575604702 | 2026-12-10 05:00:05 | `9bfa754fc88fb3d2af0bc210504873f449c7a3e2efd3d9b6c5b8f73fe91df498` |

- **What the hashes are for:** each sha256 is of the comment body as GitHub's API returns it (UTF-8, LF line endings), recorded when the copy was made. `scripts/check-prereg.sh`, run by `make precision`, uses them to catch any later change to a copy; anyone with access to the tracker can re-fetch a body and compare.
- **What cannot be checked from outside:** that these files are those comments, when they were posted, and that none was edited (the API reports the same `created_at` and `updated_at`, and no edit history, for each). The copies, the hashes and this table are in the same repository, so read all three as the maintainers' record.
- **Inside the texts:** "the user" is the founder, who approved each step. Paths under `plans/`, the scripts `run-c.sh`, `run-d.sh` and `replay.py`, commit hashes and PR numbers such as `#121` and `#123` refer to the maintainers' private workspace and pre-launch history, which this repository, whose history starts at its public release, does not hold. Links to `FastAssert/fastassert-mcp-cli` point to the private tracker.
