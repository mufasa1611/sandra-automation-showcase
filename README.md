# Sandra — Automation That Checks Its Own Results

[![Offline checks](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml)

**The problem:** a computer can answer "OK" although the work was not done properly. An automation system that believes the answer builds the next step on a mistake.

**What this code does:** it accepts a task as completed only after a separate check has looked at the result itself. Until then the file stays reserved, and nothing is repeated blindly.

![Animation: the computer answers OK twice. The first file is right and the task is completed. The second file was cut short, so the task is not completed and the file stays reserved](docs/examples/story.gif)

The **broker** is the program in the middle: it takes requests, passes them on and decides when a task is done. The **journal** is its written record. The computer, the file and the separate check are simulated here; the journal, the reservation and the rule "no matching proof, no completion" are the project's own code.

**Author:** Mohamed Farid Abdelghany · Computer engineering · Industrial robotics experience

## Try it

**Without running anything:** the animation above, the [recorded demo result](docs/examples/demo-result.json) and the [automated checks](https://github.com/mufasa1611/sandra-automation-showcase/actions/workflows/ci.yml) can be viewed directly on GitHub.

**In the browser** (needs a GitHub account and uses its Codespaces allowance): open it and run `python demo.py`.

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/mufasa1611/sandra-automation-showcase?quickstart=1)

**On your computer,** with Git and Python 3.12. There are no packages to install:

```bash
git clone https://github.com/mufasa1611/sandra-automation-showcase.git
cd sandra-automation-showcase
python demo.py
```

The demo prints both cases. This is the second one:

```text
2. The computer says OK, but the file was cut short
   computer's answer  OK, exit code 0
   separate check     the file contains "Total: 12"
   decision           NOT COMPLETED, stays VERIFYING
   reason             Observed bytes do not match requested content
   next task          has to wait: the file stays reserved for review
   after a repair     a new check finds "Total: 120": COMPLETED, file released
```

`python demo.py --json` prints the same result as data. To run the 44 automated tests:

```bash
python -m unittest discover -s tests -t . -v
```

On Linux and macOS the command may be `python3`.

## How it works

The broker (`broker_v2/`) stands between whoever asks for an action, such as an AI agent, and the computer that carries it out. The names in capitals are the states that the journal records. For each request the broker:

1. **Checks it:** is the action known, are its values within limits, and may this caller use this device?
2. **Writes it down** in the journal, a SQLite database, so that a restart does not lose it (`QUEUED`).
3. **Reserves what it touches,** so that two tasks cannot change the same file at the same time (`CLAIMED`).
4. **Collects receipts** from the computer: accepted, started, finished (`RUNNING`).
5. **Asks for separate proof** (`VERIFYING`). Only matching proof makes the task `COMPLETED`.

```mermaid
flowchart TD
 A["Request: write this text to this file"] --> B["Check the request and write it in the journal"]
 B --> C["Reserve the file"]
 C --> D["The computer works and answers OK"]
 D --> E["Separate check: read the file, compute its fingerprint (SHA-256)"]
 E --> F{"Same fingerprint as the requested text?"}
 F -->|Yes| G["COMPLETED, the file is free"]
 F -->|No or unknown| H["Not completed, the file stays reserved"]
 H -->|After review or repair| E
```

**How does it know that the result is right?** For a file, by its fingerprint: a SHA-256 value that changes when even one character is different. The broker makes sure that the proof is fresh, belongs to exactly this task and is used only once. What counts as proof for a kind of task is a rule supplied from outside. The rule for this demo is `evidence_checker` in [`journal_context.py`](tests/broker_v2/fixtures/journal_context.py). No AI model takes part in the decision.

**A reserved file is not stuck.** When the file has been put right, a new check completes the task and releases it. The demo shows this too.

The tests also cover crashes in the middle of a completion, two tasks competing for one file, forged or outdated proof, and mouse or keyboard actions that were refused or stopped halfway.

- [Running and cleaning up](docs/running.md): versions, local files, Codespaces and a focused test
- [Guide to the files](docs/files.md): what each source file does
- [Verification record](docs/verification.md): test runs, environments and limits

GitHub Actions runs the tests and the demo on Linux for every push to `main`.

## About this edition

**This repository is for illustration only.** It publishes a small part of my complete Sandra project, a platform for controlling computers remotely. The connections to real devices, the infrastructure and the credentials are left out, and names and addresses that point to them have been replaced. The complete repository is private and currently open only to me, its developer. This part is not the full system and not a finished product.

My other showcase, [Claudia](https://github.com/mufasa1611/claudia-ai-showcase), covers the step before this one: finding what can be pressed on a screen.

No open-source license is granted for the original project code. Separately installed components remain subject to their own terms; see [dependency notices](THIRD_PARTY_NOTICES.md).
