"""An offline operation lifecycle using the real journal and synthetic evidence."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from broker_v2.contract import ExecutorBinding, sha
from broker_v2.journal import QueueJournal
from broker_v2.verification import ProbeBinding
from tests.broker_v2.fixtures.journal_context import OWNER, BIND, GRANT, NOW, request, evidence_checker


def main():
    with TemporaryDirectory() as temporary:
        db = Path(temporary)/"journal.sqlite"
        journal = QueueJournal(db, evidence_checker=evidence_checker)
        trace = []
        operation = journal.submit_verified(request(), OWNER, BIND, GRANT, NOW)
        trace.append(journal.status(OWNER, operation)["state"])
        epoch = journal.claim(OWNER, operation, NOW+1, BIND, GRANT, NOW)
        trace.append(journal.status(OWNER, operation)["state"])
        journal.transition(OWNER, operation, epoch, "RUNNING")
        trace.append(journal.status(OWNER, operation)["state"])
        row = journal.status(OWNER, operation)
        result = {"operation_id": operation, "request_id": row["request_id"],
                  "spec_sha256": row["spec_sha256"], "device_id": "pc", "ok": True, "exit_code": 0}
        executor = ExecutorBinding("owner", "pc", "a"*64, "fixture-session", "fixture-boot")
        for sequence, stage in enumerate(("ACCEPTED", "STARTED", "FINISHED"), 1):
            journal.receipt(OWNER, operation, executor,
                {"request_id": row["request_id"], "spec_hash": row["spec_sha256"], "device": "pc",
                 "stage": stage, "session": executor.session, "boot": executor.boot,
                 "sequence": sequence, "result_hash": sha(result)})
        journal.transition(OWNER, operation, epoch, "VERIFYING")
        trace.append(journal.status(OWNER, operation)["state"])
        probe = ProbeBinding("owner", "pc", "a"*64, "synthetic-read-only-probe")
        challenge = journal.begin_probe(OWNER, operation, epoch, probe, NOW+2)
        proof = {"nonce": challenge["nonce"], "operation_id": operation,
                 "request_id": row["request_id"], "spec_sha256": row["spec_sha256"],
                 "device_id": "pc", "recorded_epoch": NOW+3,
                 "facts": {"path": r"C:\fixture\a", "exists": True,
                           "sha256": hashlib.sha256(b"x").hexdigest(),
                           "volume_id": "volume-fixture", "file_id": "file-fixture", "reparse_free": True}}
        journal.finalize_verified(OWNER, operation, epoch, probe, proof, result, NOW+4)
        trace.append(journal.status(OWNER, operation)["state"])
        replay = journal.finalize_verified(OWNER, operation, epoch, probe, proof, result, NOW+10)
        recovered = QueueJournal(db, evidence_checker=evidence_checker).status(OWNER, operation)["state"]
        print(json.dumps({"mode": "synthetic evidence; no remote execution",
                          "states": trace, "idempotent_replay": replay["replayed"],
                          "state_after_restart": recovered}, indent=2))


if __name__ == "__main__":
    main()
