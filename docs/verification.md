# Verification record

Back to the [README](../README.md). Last updated 30 December 2026.

| Check | Result | Environment |
| --- | --- | --- |
| Automated tests | 44 passed; no failures or skips | Windows, Python 3.12.10, standard library only |
| Demo, correct file | QUEUED → CLAIMED → RUNNING → VERIFYING → COMPLETED | Same environment |
| Demo, file cut short | Completion refused, file stays reserved; released by a new check after a repair | Same environment |
| Same completion sent twice | Recognised as a repeat, nothing done twice | Same environment |
| Journal closed and opened again | Both decisions unchanged | Same environment |
| Tests and demo on Linux | See the [latest hosted run](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml) | GitHub Actions, Python 3.12 |

The [recorded result](examples/demo-result.json) is the output of `python demo.py --json`. To repeat the checks, follow the [README](../README.md#try-it).

## Problems found and fixed

- **Tests failed on Windows.** 11 of the first 30 tests left SQLite connections open, and Windows does not delete a file that is still in use. The tests now close every connection. The journal code was not affected.
- **Refused mouse and keyboard actions could not be checked here.** That path referred to a private module that is not part of this edition, and no test covered it. The two checks it needs are now in `broker_v2/input_evidence.py`.
- **Longer batches could not be verified.** Up to 10 steps were accepted, but evidence was checked for at most 5. Both now use the same limit.
- **An incomplete record of a failed screenshot was accepted.** A bare `ok: false` was enough to mark the operation `FAILED` and release its reservation. The record must now be complete and belong to that exact step.

Tests cover the last three cases, including forged, altered and incomplete evidence.

## Limits

- No remote command runs and no real device is connected. The computer, its receipts and the separate check are simulated.
- The tests cover the modules in this repository, not the full private platform.
- `QueueJournal.upgrade_offline_copy`, the offline database migration, relies on POSIX file ownership checks and does not run on Windows.
- `docs/make_animation.py` draws the animation from a real run and needs Pillow; the demo and the tests need no packages.

## Check before publishing

On 29 December 2026 the history was searched for common credential patterns, private network addresses and infrastructure identifiers, with no matches. This limited check is not a security audit. The repository contains no environment files, private camera material or model weights. See [dependency notices](../THIRD_PARTY_NOTICES.md).
