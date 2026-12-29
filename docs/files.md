# Guide to the files

Back to the [README](../README.md).

**Broker: record, reserve, verify**

| File | What it does |
| --- | --- |
| `broker_v2/contract.py` | Defines a request, a caller, a device and a reservation, and decides when two reservations conflict |
| `broker_v2/dispatcher/journal.py` | The journal: takes requests in, reserves resources, records every change of state |
| `broker_v2/schema.py` | The journal's database tables, and the check that an existing database has the right ones |
| `broker_v2/verification.py` | Decides whether an operation can complete: the proof must be fresh, belong to this operation, be used only once, and pass the rule for this kind of task |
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
| `demo.py` | Takes two simulated operations through the journal: a true success and a false one |
| `tests/` | The automated tests, with made-up requests and evidence |
| `tests/broker_v2/fixtures/journal_context.py` | The made-up requests, and the rule that the demo and the tests supply to the broker: does the fingerprint of the file match the requested content? |
| `docs/` | The recorded demo result, the animation and the script that draws it, and the verification record |
