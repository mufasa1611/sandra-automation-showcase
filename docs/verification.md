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
