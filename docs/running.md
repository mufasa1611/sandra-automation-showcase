# Running and cleaning up

Back to the [README](../README.md).

## Codespaces

This opens a ready-made Python 3.12 environment; nothing is installed on your computer. It needs a GitHub account and uses that account's Codespaces allowance. When the terminal is ready, run `python demo.py`.

To run the tests there as well:

```bash
python -B -m unittest discover -s tests -t . -v
```

Stop or [delete your Codespace](https://github.com/codespaces) when finished. A stopped Codespace can still use storage allowance.

## On your computer

Check your interpreter with `python --version` (or `python3 --version`); the project uses Python 3.12. There are no packages to install.

The demo uses a temporary SQLite database that is removed on normal exit; it prints its result and does not create a permanent database. The checkout and possible Python bytecode caches remain. Use `python -B` in place of `python` to avoid writing bytecode caches, and remove your checkout when you no longer need it.

## A focused test

This runs just the test that refuses incomplete evidence and keeps the reservation:

```bash
python -B -m unittest tests.broker_v2.test_input_rejection.InputRejectionTests.test_incomplete_refresh_failure_keeps_the_claim -v
```
