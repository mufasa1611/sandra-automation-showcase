# Verification record

**Date:** 29 December 2026  
**Tested source snapshot:** `43d2fd3b27f54b6b1f258e5d99e2207e4a6bae9f` (original 33-file showcase). Subsequent changes add CI and documentation, not the automation logic.

Executed on Linux with Python 3.12.16 and the standard library only.

| Check | Result |
| --- | --- |
| Regression suite | 30 passed; no failures or skips |
| Synthetic lifecycle | QUEUED → CLAIMED → RUNNING → VERIFYING → COMPLETED |
| Identical completion replay | Recognized as idempotent |
| Journal reopened after restart | State remained COMPLETED |

See the [actual JSON output](examples/demo-result.json).

## Reproduce

From the repository root:

```bash
python demo.py
python -m unittest discover -s tests -t . -v
```

The example exercises the operation journal and uses simulated executor and verification receipts. It does not execute remote commands or connect to a real device. The tests cover the selected offline contract, journal, protocol and verification modules, not the entire deployed platform.

The [first hosted CI run](https://github.com/mufasa1611/sandra-automation-showcase/actions/runs/52565165019) ended without recorded job steps. The local execution above preceded the successful hosted rerun recorded below.

## Hosted CI follow-up and release preparation

The [follow-up hosted run](https://github.com/mufasa1611/sandra-automation-showcase/actions/runs/52567099157) also reported failure without recorded job steps; the log endpoint returned no retrievable log. Its cause is not established, and the independent test evidence remains separate from hosted CI.

The main-branch history was checked for common credential patterns, private network addresses, and infrastructure identifiers. No matches were found in the reviewed text blobs; this limited check is not a comprehensive security audit. The repository includes no environment files, private camera material, or model weights. See [dependency notices](../THIRD_PARTY_NOTICES.md).

## Successful hosted verification (29 December 2026)

[GitHub Actions run 52577929581, attempt 2](https://github.com/mufasa1611/sandra-automation-showcase/actions/runs/52577929581/attempts/2) completed successfully on the public showcase. All 30 regression tests passed, with no failures or skips. The runner validated the full five-state lifecycle, the idempotent replay, and the persisted completed state after reopening the journal. The previous runs' lack of job steps does not establish their cause.

## Windows follow-up (29 December 2026)

Running the suite on Windows (Python 3.12.10) showed two problems that the Linux runs had not:

- **11 of the 30 tests ended with an error on Windows.** The tests left SQLite connections open, and Windows does not delete a file that is still in use. The tests now close every connection they open. The journal code itself was not affected.
- **The rejected-input path referred to a private module that is not part of this edition,** so it could not run here, and no test covered it. The two evidence checks it needs are now in `broker_v2/input_evidence.py`, without any device or transport code.

A review of that change found two more problems, both now fixed:

- **Longer batches could not be verified.** A batch of up to 10 steps was accepted, but its evidence was checked for at most 5. Both now use the same limit.
- **An incomplete record of a failed screenshot was accepted.** A bare `ok: false` was enough to mark the operation `FAILED` and release its claim. The record must now be complete and belong to that exact step; otherwise the claim is kept.

Ten tests were added for refused inputs and stopped batches, including forged, altered and incomplete evidence.

| Check | Result | Environment |
| --- | --- | --- |
| Regression suite | 40 passed; no failures or skips | Windows, Python 3.12.10 |
| Synthetic lifecycle demo | Same result as the recorded JSON | Same Windows environment |

## Demo with a false success (29 December 2026)

`demo.py` now takes two operations through the journal. Both get the answer "OK"; in the second one the simulated file was cut short, so the completion is refused and the file stays reserved. The broker code did not change. `docs/make_animation.py` draws `docs/examples/story.gif` from a real run and needs Pillow; the demo and the tests need no packages.

| Check | Result | Environment |
| --- | --- | --- |
| Complete test suite | 43 passed; no failures or skips | Windows, Python 3.12.10 |

`QueueJournal.upgrade_offline_copy`, the offline database migration, relies on POSIX file ownership checks and does not run on Windows.
