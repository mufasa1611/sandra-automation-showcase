# Sandra — Reliable Intelligent Automation

[![Offline checks](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml)

Sandra is my experimental distributed computer-control and automation platform. A central engineering goal is that an automation system must not claim success simply because a command returned successfully: it must demonstrate that the intended result occurred.

**Author:** Mohamed Farid Abdelghany · Computer engineering · Industrial robotics experience

This offline edition contains selected Python modules from the larger private project. It exposes the operation contract, transactional SQLite journal, resource claims, execution receipts and independent verification logic without connecting to any real device.

## Quick start

No API keys, AI models, personal servers or physical devices are required.

### Review without running code

[Read the recorded demo result](docs/examples/demo-result.json) · [See the verification record](docs/verification.md)

These examples are available directly on GitHub without a download or a GitHub account. The [automated checks](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml) show the latest test status. Use either option below only if you want to reproduce the results yourself.

### Run in the browser (optional)

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/mufasa1611/sandra-automation-showcase?quickstart=1)

This opens a ready-made Python 3.12 environment; nothing is installed on your computer. It needs a GitHub account and uses that account's Codespaces allowance. When the terminal is ready, run `python demo.py`. To run the regression suite there as well, use `python -B -m unittest discover -s tests -t . -v`.

Stop or [delete your Codespace](https://github.com/codespaces) when finished. A stopped Codespace can still use storage allowance.

### On your computer

Requires Git and Python 3.12. Check your interpreter with `python --version` (or `python3 --version`). There are no packages to install.

```bash
git clone https://github.com/mufasa1611/sandra-automation-showcase.git
cd sandra-automation-showcase
python demo.py
python -m unittest discover -s tests -t . -v
```

On Linux and macOS the command may be `python3`. The demo uses a temporary SQLite database that is removed on normal exit; it prints its result rather than creating a permanent database. The checkout and possible Python bytecode caches remain. Use `python -B` in place of `python` to avoid writing bytecode caches; remove your checkout when you no longer need it.

For a focused example of the safety logic, run just the test that refuses incomplete evidence and retains the resource claim:

```bash
python -B -m unittest tests.broker_v2.test_input_rejection.InputRejectionTests.test_incomplete_refresh_failure_keeps_the_claim -v
```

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

## What the broker does

The broker (`broker_v2/`) stands between whoever asks for an action and the computer that carries it out. In the complete project the request can come from an AI agent; here it comes from the demo or a test. For each request the broker:

1. **Checks it:** is the action known, are its values within limits, and is this caller allowed to use this device?
2. **Writes it down** in a SQLite journal, so that a restart does not lose it.
3. **Reserves what it touches,** so that two operations cannot change the same file at the same time.
4. **Collects receipts** from the computer that does the work: accepted, started, finished.
5. **Asks for separate proof** that the result is really there. Only then is the operation `COMPLETED`. When the outcome is unknown, the reservation stays and nothing is repeated automatically.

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

## Guide to the files

**Broker: record, reserve, verify**

| File | What it does |
| --- | --- |
| `broker_v2/contract.py` | Defines a request, a caller, a device and a reservation, and decides when two reservations conflict |
| `broker_v2/dispatcher/journal.py` | The journal: takes requests in, reserves resources, records every change of state |
| `broker_v2/schema.py` | The journal's database tables, and the check that an existing database has the right ones |
| `broker_v2/verification.py` | Compares the separate proof with the request before an operation can complete |
| `broker_v2/input_evidence.py` | Checks the evidence when a mouse or keyboard action was refused or stopped halfway |
| `broker_v2/continuity.py` | Records which connection an operation was sent over, and prevents a second send |
| `broker_v2/external_stop.py` | For an operation that never reported back: after a reviewed stop and restart of the computer, it releases the reservation; the outcome stays unconfirmed |
| `broker_v2/operation_diagnostics.py` | Explains why an outcome is unknown, using field names and codes only, never the content of the reply |
| `broker_v2/ports.py` | The connection point for a real device adapter; none is included here |
| `broker_v2/journal.py` | A short import path to the journal |

**Which actions are allowed, and with which values**

| File | What it does |
| --- | --- |
| `broker_v2/operation_validation.py` | Files, processes, services, scripts and local account names |
| `broker_v2/management_contract.py` | Computer management: files, programs, services, power |
| `broker_v2/desktop_contract.py` | Desktop control: screenshots, mouse and keyboard |
| `broker_v2/message_contract.py` | Messages shown on a computer, and their replies |

**Windows desktop rules** (calculation and checks only; nothing is clicked)

| File | What it does |
| --- | --- |
| `broker_v2/adapters/windows/actions.py` | Checks mouse and keyboard steps and records each one, so that it is not sent twice |
| `broker_v2/adapters/windows/geometry.py` | Converts a point in a screenshot to the right place on one or more monitors |
| `broker_v2/adapters/windows/policy.py` | Limits control to what the user allowed, for the time they allowed it |

**Messages, demo and tests**

| File | What it does |
| --- | --- |
| `endpoint_protocol/contract.py` | The exact message format between the broker and the program on the controlled computer |
| `demo.py` | Takes one simulated operation through the journal, from request to proof |
| `tests/` | The automated tests, with made-up requests and evidence |
| `docs/` | The recorded demo result and the verification record |

The larger project includes actual endpoint adapters and deployment tooling; those runtime integrations, infrastructure and credentials are intentionally excluded. This edition does not represent a validated production deployment or expose a live management service. The offline database migration (`QueueJournal.upgrade_offline_copy`) relies on POSIX file ownership checks and does not run on Windows.

Selected source has been adapted to replace infrastructure-specific identifiers and addresses. No open-source license is granted for the original project code. Separately installed third-party components remain subject to their own terms; see [dependency notices](THIRD_PARTY_NOTICES.md).

## About this edition

**This repository is for illustration only.** It publishes a small part of my complete Sandra project to show how I design, document and test this kind of software. The complete repository is private and currently open only to me, its developer. This part runs on its own with simulated data; it is not the full system and not a finished product.
