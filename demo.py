"""Two offline operations through the real journal: one true success and one false one.

The computer, its disk and the separate check are simulated. The journal, the reservations and the rule that only
matching proof completes an operation are the published broker code. What counts as proof is supplied to the broker
from outside: here that is `evidence_checker`, which compares the fingerprint (SHA-256) of the file.
"""
import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from broker_v2.contract import ExecutorBinding, sha
from broker_v2.journal import QueueJournal
from broker_v2.verification import ProbeBinding
from tests.broker_v2.fixtures.journal_context import OWNER, BIND, GRANT, NOW, request, evidence_checker

FILE = r"C:\reports\daily.txt"
WANTED = "Total: 120"
CUT_SHORT = "Total: 12"


def write_request(number):
    return request(number, path=FILE, arguments={
        "path": FILE, "content_base64": base64.b64encode(WANTED.encode()).decode(), "expected_sha256": "missing"})


def run(written):
    """One request to write WANTED. The simulated computer leaves `written` on its disk and always answers OK."""
    with TemporaryDirectory() as temporary:
        db = Path(temporary)/"journal.sqlite"
        journal = QueueJournal(db, evidence_checker=evidence_checker)
        states = []

        def note():
            states.append(journal.status(OWNER, operation)["state"])

        operation = journal.submit_verified(write_request(1), OWNER, BIND, GRANT, NOW)
        note()
        epoch = journal.claim(OWNER, operation, NOW+1, BIND, GRANT, NOW)
        note()
        journal.transition(OWNER, operation, epoch, "RUNNING")
        note()

        # The computer does the work and answers with receipts.
        disk = {FILE: written.encode()}
        row = journal.status(OWNER, operation)
        answer = {"operation_id": operation, "request_id": row["request_id"],
                  "spec_sha256": row["spec_sha256"], "device_id": "pc", "ok": True, "exit_code": 0}
        executor = ExecutorBinding("owner", "pc", "a"*64, "fixture-session", "fixture-boot")
        for sequence, stage in enumerate(("ACCEPTED", "STARTED", "FINISHED"), 1):
            journal.receipt(OWNER, operation, executor,
                {"request_id": row["request_id"], "spec_hash": row["spec_sha256"], "device": "pc",
                 "stage": stage, "session": executor.session, "boot": executor.boot,
                 "sequence": sequence, "result_hash": sha(answer)})
        journal.transition(OWNER, operation, epoch, "VERIFYING")
        note()

        # A separate, read-only check looks at the file itself.
        probe = ProbeBinding("owner", "pc", "a"*64, "synthetic-read-only-probe")

        def look(now):
            challenge = journal.begin_probe(OWNER, operation, epoch, probe, now)
            return {"nonce": challenge["nonce"], "operation_id": operation,
                    "request_id": row["request_id"], "spec_sha256": row["spec_sha256"],
                    "device_id": "pc", "recorded_epoch": now+1,
                    "facts": {"path": FILE, "exists": True, "sha256": hashlib.sha256(disk[FILE]).hexdigest(),
                              "volume_id": "volume-fixture", "file_id": "file-fixture", "reparse_free": True}}

        proof = look(NOW+2)
        refused = replayed = None
        try:
            journal.finalize_verified(OWNER, operation, epoch, probe, proof, answer, NOW+4)
            note()
            replayed = journal.finalize_verified(OWNER, operation, epoch, probe, proof, answer, NOW+10)["replayed"]
        except ValueError as error:
            refused = str(error)

        # Another request for the same file may start only when this one no longer holds it.
        following = journal.submit_verified(write_request(2), OWNER, BIND, GRANT, NOW)
        file_held = journal.claim(OWNER, following, NOW+1, BIND, GRANT, NOW) is None
        reopened = QueueJournal(db, evidence_checker=evidence_checker)
        result = {"answer": answer, "found": disk[FILE].decode(), "states": list(states), "refused": refused,
                  "replayed": replayed, "file_held": file_held,
                  "state_after_restart": reopened.status(OWNER, operation)["state"]}

        # The reservation is not a dead end: once the file is right, a new check completes the operation.
        if refused:
            disk[FILE] = WANTED.encode()
            journal.finalize_verified(OWNER, operation, epoch, probe, look(NOW+5), answer, NOW+7)
            result["after_repair"] = journal.status(OWNER, operation)["state"]
            result["released_after_repair"] = journal.claim(OWNER, following, NOW+8, BIND, GRANT, NOW+8) is not None
        return result


def as_json(good, bad):
    return {"mode": "synthetic evidence; no remote execution",
            "states": good["states"], "idempotent_replay": good["replayed"],
            "state_after_restart": good["state_after_restart"],
            "false_success": {"computer_answered_ok": bad["answer"]["ok"], "states": bad["states"],
                              "refused_because": bad["refused"], "file_still_reserved": bad["file_held"],
                              "state_after_restart": bad["state_after_restart"],
                              "state_after_repair_and_new_check": bad["after_repair"],
                              "file_released_after_repair": bad["released_after_repair"]}}


def as_text(good, bad):
    lines = [f'Task: write "{WANTED}" to {FILE}', "(simulated: no real file or computer is touched)"]
    for title, result in (("1. The computer says OK, and the file is right", good),
                          ("2. The computer says OK, but the file was cut short", bad)):
        answer = result["answer"]
        lines += ["", title,
                  f"   computer's answer  {'OK' if answer['ok'] else 'failed'}, exit code {answer['exit_code']}",
                  f"   separate check     the file contains \"{result['found']}\""]
        if result["refused"]:
            lines += [f"   decision           NOT COMPLETED, stays {result['state_after_restart']}",
                      f"   reason             {result['refused']}"]
        else:
            lines += [f"   decision           {result['states'][-1]}"]
        lines += ["   next task          " + ("has to wait: the file stays reserved for review" if result["file_held"]
                                             else "may use the file: the reservation is released")]
        if result["refused"]:
            lines += [f"   after a repair     a new check finds \"{WANTED}\": {result['after_repair']}, file released"]
    return "\n".join(lines + ["", "Both decisions are still there after the journal is closed and opened again."])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true",
                        help="print the result as data (also the default when the output goes to a file)")
    args = parser.parse_args()
    good, bad = run(WANTED), run(CUT_SHORT)
    if args.json or not sys.stdout.isatty():
        print(json.dumps(as_json(good, bad), indent=2))
    else:
        print(as_text(good, bad))


if __name__ == "__main__":
    main()
