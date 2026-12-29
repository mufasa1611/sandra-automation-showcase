# Sandra — Reliable Intelligent Automation

[![Offline checks](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml)

Sandra is my experimental distributed computer-control and automation platform. A central engineering goal is that an automation system must not claim success simply because a command returned successfully: it must demonstrate that the intended result occurred.

**Author:** Mohamed Farid Abdelghany · Computer engineering · Industrial robotics experience

This offline edition contains selected Python modules from the larger private project. It exposes the operation contract, transactional SQLite journal, resource claims, execution receipts and independent verification logic without connecting to any real device.

## Quick start

No API keys, AI models, personal servers or physical devices are required.

### In the browser

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/mufasa1611/sandra-automation-showcase?quickstart=1)

This opens a ready-made Python 3.12 environment; nothing is installed on your computer. It needs a GitHub account and uses that account's Codespaces allowance. When the terminal is ready, run `python demo.py`.

### On your computer

Requires Git and Python 3.12. There are no packages to install.

```bash
git clone https://github.com/mufasa1611/sandra-automation-showcase.git
cd sandra-automation-showcase
python demo.py
python -m unittest discover -s tests -t . -v
```

On Linux and macOS the command may be `python3`.

### What you should see

`demo.py` takes one simulated operation through its complete lifecycle and prints:

```json
{
  "mode": "synthetic evidence; no remote execution",
  "states": [
    "QUEUED",
    "CLAIMED",
    "RUNNING",
    "VERIFYING",
    "COMPLETED"
  ],
  "idempotent_replay": true,
  "state_after_restart": "COMPLETED"
}
```

The second command runs the automated tests for the published modules. It ends with `Ran 40 tests` and `OK`.

## Engineering highlights

- **Bounded operation contracts:** validate argument shapes, file paths and requested actions before admission.
- **Durable state:** record queue transitions and competing resource claims atomically.
- **Independent verification:** bind completion to matching execution evidence and a separate read-only observation.
- **Idempotency:** duplicate completion is recognized; conflicting proof is rejected.
- **Failure handling:** unknown execution outcomes retain their claims instead of being silently replayed. A refused or partly executed input is recorded as `FAILED` only with matching evidence, and can never be recorded as success.
- **Recovery:** persisted state survives process restarts; crash tests cover completion checkpoints.

```mermaid
flowchart LR
 A["Operation request"] --> B["Contract & scope"]
 B --> C["SQLite journal & claim"]
 C --> D["Simulated executor receipts"]
 D --> E["Independent evidence"]
 E --> F{"Verified?"}
 F -->|Yes| G["Completed"]
 F -->|No or uncertain| H["Retain state for review"]
```

## What the demo shows

The demo exercises the real journal through a synthetic operation lifecycle. No command, remote file write or network request is performed. The [recorded result](docs/examples/demo-result.json) shows all five expected states, recognition of a repeated completion (`idempotent_replay`), and a completed state that survives reopening the journal. This is synthetic evidence, not a remote device operation.

## Verification

**40 tests pass on Windows with Python 3.12.10** (checked 29 December 2026). They cover rejection of malformed inputs, conflicting claims, receipt ordering, verification proof mismatches, refused and stopped inputs, replay behavior and transactional rollback after simulated crashes.

GitHub Actions runs the suite and the demo on Linux for every push to `main`; the badge above shows the latest result. See the [verification record](docs/verification.md) for earlier runs, reproduction steps and limitations.

| Source area | Responsibility |
| --- | --- |
| `broker_v2/contract.py`, `operation_validation.py` | Canonical values and validation |
| `broker_v2/dispatcher/journal.py`, `schema.py` | Persistent operation state and transactions |
| `broker_v2/verification.py` | Independent evidence and completion |
| `broker_v2/input_evidence.py` | Evidence checks for refused and stopped desktop input |
| `endpoint_protocol/` | Protocol validation types |
| `tests/` | Isolated regression tests and synthetic fixtures |

The larger project includes actual endpoint adapters and deployment tooling; those runtime integrations, infrastructure and credentials are intentionally excluded. This edition does not represent a validated production deployment or expose a live management service. The offline database migration (`QueueJournal.upgrade_offline_copy`) relies on POSIX file ownership checks and does not run on Windows.

Selected source has been adapted to replace infrastructure-specific identifiers and addresses. This portfolio edition is presented for technical review. No open-source license is granted for the original project code. Separately installed third-party components remain subject to their own terms; see [dependency notices](THIRD_PARTY_NOTICES.md).
