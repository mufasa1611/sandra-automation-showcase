"""Explicit host-reviewed termination barriers; never effect reconciliation.

No MCP method, provider, default verifier, runtime migration, or dispatch lives
here. A host must authenticate approval, historical stop/reboot results, and a
fresh pinned-machine observation outside SQLite. Only synchronous file_write is
reviewed: reboot cannot cancel arbitrary scheduled or persistent effects.
"""
from contextlib import closing
from dataclasses import dataclass
import json
import math
import secrets
import sqlite3
import time

from .contract import HEX32, canonical, hex_value, sha


PROFILE = 'windows_synchronous_file_write_v1'
BOOT_MAX_AGE_SECONDS = 30
BOOT_UPTIME_MARGIN_MS = 5000
TABLE = 'v2_external_stops'
SCHEMA = '''CREATE TABLE IF NOT EXISTS v2_external_stops(
    operation_id INTEGER NOT NULL REFERENCES v2_operations(id), epoch INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('UNKNOWN','REVIEW_REQUIRED')),
    source TEXT NOT NULL CHECK(source='reviewed_external_stop'),
    profile TEXT NOT NULL, verifier_id TEXT NOT NULL, snapshot_sha256 TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL, evidence_json TEXT NOT NULL, recorded REAL NOT NULL,
    PRIMARY KEY(operation_id,epoch))'''


@dataclass(frozen=True)
class ExternalStopVerifier:
    """Host-owned trust context, never constructed from an operation payload.

    checker(snapshot, evidence) must independently authenticate exact approved
    plan hashes/results and the fresh nonce-bound pinned-device boot evidence.
    It must establish that the original dispatch used this reviewed transient
    execution profile and that instance_id names its actual broker process.
    Returning True is an authority decision, not acceptance of caller booleans.
    """
    owner_id: str
    verifier_id: str
    checker: object


def table_exists(c):
    return c.execute("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?", (TABLE,)).fetchone() is not None


def recorded(c, oid, epoch):
    if not table_exists(c):
        return None
    return c.execute('SELECT * FROM v2_external_stops WHERE operation_id=? AND epoch=?', (oid, epoch)).fetchone()


def _time(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError('Finite nonnegative host time required')
    return value


def _text(value, maximum=256):
    if not isinstance(value, str) or not 1 <= len(value) <= maximum or any(ord(x) < 32 for x in value):
        raise ValueError('Bounded exact evidence identifier required')


def _bounded(value):
    if not isinstance(value, dict) or len(canonical(value).encode()) > 16384:
        raise ValueError('Bounded structured external-stop evidence required')
    # Own immutable serialization before calling host code or opening a tx.
    return json.loads(canonical(value))


def _context(journal, c, principal, oid, epoch):
    journal._attempt_key(principal, oid, epoch)
    row = journal._scoped_row(c, principal, oid, origin=True)
    binding = c.execute('SELECT * FROM v2_request_bindings WHERE operation_id=?', (oid,)).fetchone()
    held = c.execute('SELECT fencing_epoch FROM v2_claims WHERE operation_id=?', (oid,)).fetchone()
    if (not binding or row['fencing_epoch'] != epoch or row['state'] not in {'UNKNOWN', 'REVIEW_REQUIRED'}
            or not held or held['fencing_epoch'] != epoch):
        raise ValueError('Exact uncertain held original attempt required')
    request = json.loads(binding['request_json'])
    if request.get('operation') != 'file_write':
        raise ValueError('No reviewed transient execution profile for this operation')
    public = dict(operation_id=oid, fencing_epoch=epoch, owner_id=row['owner'], origin_client=row['client'],
                  request_id=row['request_id'], device_id=row['device'], spec_sha256=row['spec_hash'],
                  identity_sha256=binding['identity_sha256'], policy_sha256=binding['policy_sha256'],
                  operation='file_write', state=row['state'])
    history = {'operation': dict(row), 'binding': dict(binding),
               'transitions': [tuple(x) for x in c.execute('SELECT * FROM v2_transitions WHERE operation_id=? ORDER BY seq', (oid,))],
               'routes': [tuple(x) for x in c.execute('SELECT * FROM v2_route_attempts WHERE operation_id=? ORDER BY generation', (oid,))],
               'receipts': [tuple(x) for x in c.execute('SELECT * FROM v2_receipts WHERE operation_id=? ORDER BY stage', (oid,))]}
    return public, sha(history)


def prepare(journal, principal, oid, epoch, *, now):
    """Read-only snapshot for one exact reviewed action; contains no file bytes."""
    _time(now)
    with closing(sqlite3.connect('file:' + journal.path + '?mode=ro', uri=True, timeout=2)) as c:
        binding, context_hash = _context(journal, c, principal, oid, epoch)
    snapshot = dict(version=1, profile=PROFILE, binding=binding, context_sha256=context_hash,
                    nonce=secrets.token_hex(16), issued_epoch=now, expires_epoch=now + 300)
    snapshot['snapshot_sha256'] = sha(snapshot)
    return snapshot


def _validate_snapshot(journal, c, principal, oid, epoch, snapshot, now):
    if set(snapshot) != {'version', 'profile', 'binding', 'context_sha256', 'nonce', 'issued_epoch', 'expires_epoch', 'snapshot_sha256'}:
        raise ValueError('Exact prepared snapshot required')
    if (type(snapshot['version']) is not int or snapshot['version'] != 1 or snapshot['profile'] != PROFILE
            or sha({k: v for k, v in snapshot.items() if k != 'snapshot_sha256'}) != snapshot['snapshot_sha256']):
        raise ValueError('Snapshot version/profile/hash mismatch')
    hex_value(snapshot['nonce'], HEX32)
    if (not _time(snapshot['issued_epoch']) <= now < _time(snapshot['expires_epoch'])
            or snapshot['expires_epoch'] - snapshot['issued_epoch'] != 300):
        raise ValueError('Expired or future external-stop snapshot')
    binding, context_hash = _context(journal, c, principal, oid, epoch)
    if snapshot['binding'] != binding or snapshot['context_sha256'] != context_hash:
        raise ValueError('Original attempt changed since review')


def _validate_evidence(snapshot, evidence, now):
    shapes = {
        'review': {'plan_id', 'approval_sha256', 'approved_epoch'},
        'broker_stop': {'plan_id', 'result_sha256', 'instance_id', 'verified_epoch'},
        'windows_reboot': {'plan_id', 'result_sha256', 'started_epoch', 'completed_epoch', 'previous_boot_id'},
        'boot_observation': {'boot_id', 'identity_sha256', 'nonce', 'observed_epoch', 'evidence_sha256'},
    }
    if set(evidence) != set(shapes) or any(not isinstance(evidence[k], dict) for k in shapes):
        raise ValueError('Exact reviewed stop/reboot/observation evidence required')
    uptime_keys = {'native_uptime_ms', 'observation_started_epoch'}
    for key, shape in shapes.items():
        allowed = (shape, shape | uptime_keys) if key == 'boot_observation' else (shape,)
        if set(evidence[key]) not in allowed:
            raise ValueError('Exact reviewed stop/reboot/observation evidence required')
    review, stop, reboot, boot = (evidence[k] for k in shapes)
    for part in (review, stop, reboot):
        hex_value(part['plan_id'], HEX32)
    for value in (review['approval_sha256'], stop['result_sha256'], reboot['result_sha256'], boot['evidence_sha256'], boot['identity_sha256']):
        hex_value(value)
    _text(stop['instance_id']); _text(boot['boot_id'], 128)
    if reboot['previous_boot_id'] is not None:
        _text(reboot['previous_boot_id'], 128)
    if not (_time(stop['verified_epoch']) <= _time(reboot['started_epoch']) <= _time(reboot['completed_epoch'])
            <= _time(boot['observed_epoch']) <= now):
        raise ValueError('Broker cessation must precede reboot and fresh observation')
    if not (snapshot['issued_epoch'] <= boot['observed_epoch'] and snapshot['issued_epoch'] <= _time(review['approved_epoch']) <= now):
        raise ValueError('Fresh approval and boot observation required')
    if now - boot['observed_epoch'] > BOOT_MAX_AGE_SECONDS:
        raise ValueError('Pinned boot observation is no longer fresh')
    if (boot['identity_sha256'] != snapshot['binding']['identity_sha256'] or boot['nonce'] != snapshot['nonce']
            or reboot['previous_boot_id'] == boot['boot_id']):
        raise ValueError('Changed boot on exact challenged device required')
    if uptime_keys <= set(boot):
        if (type(boot['native_uptime_ms']) is not int or not 0 <= boot['native_uptime_ms'] <= 2**64 - 1
                or not snapshot['issued_epoch'] <= _time(boot['observation_started_epoch']) <= boot['observed_epoch']):
            raise ValueError('Exact native uptime and ordered host observation interval required')
    if reboot['previous_boot_id'] is None:
        # The sample is taken after the host starts its authenticated read.
        # host-start minus sampled native uptime is therefore a conservative
        # lower bound on boot time; Windows wall-clock timestamps are not used.
        # The safety margin also excludes a borderline clock/measurement result.
        if (not uptime_keys <= set(boot) or boot['native_uptime_ms'] + BOOT_UPTIME_MARGIN_MS
                > (boot['observation_started_epoch'] - reboot['started_epoch']) * 1000):
            raise ValueError('Native uptime does not prove boot after approved reboot and broker cessation')


def _result(row, replayed):
    return dict(operation_id=row['operation_id'], fencing_epoch=row['epoch'], state=row['outcome'],
                external_stop_verified=True, local_attempt_ended=False, automatic_replay=False,
                completion_verified=False, evidence_sha256=row['evidence_sha256'], replayed=replayed)


def _no_current_attempt(journal, principal, oid, epoch):
    key = journal._attempt_key(principal, oid, epoch)
    with journal._attempt_guard:
        if key in journal._fresh_claims or key in journal._attempt_futures:
            raise ValueError('Current journal still owns the original attempt')


def _previous(journal, c, principal, oid, epoch, snapshot, evidence_hash, verifier):
    row = journal._scoped_row(c, principal, oid, origin=True)
    if row['fencing_epoch'] != epoch:
        raise ValueError('Stale original attempt epoch')
    previous = recorded(c, oid, epoch)
    if previous:
        if (previous['snapshot_sha256'] != snapshot.get('snapshot_sha256') or previous['evidence_sha256'] != evidence_hash
                or previous['verifier_id'] != verifier.verifier_id):
            raise ValueError('Conflicting immutable external-stop evidence')
        if c.execute('SELECT 1 FROM v2_claims WHERE operation_id=?', (oid,)).fetchone():
            raise ValueError('Unexpected claim after recorded external stop')
        return _result(previous, True)


def record(journal, principal, oid, epoch, snapshot, evidence, *, now, verifier=None):
    """Atomically audit a verified barrier and release only its original claim.

    The trusted checker performs independent reads outside SQLite; the exact
    original operation/history snapshot is then revalidated inside the write tx.
    A duplicate reads durable evidence, including after expiry/restart.
    """
    journal._attempt_key(principal, oid, epoch)
    _time(now)
    started = time.monotonic()
    if (not isinstance(verifier, ExternalStopVerifier) or verifier.owner_id != principal.owner
            or not callable(verifier.checker)):
        raise ValueError('Explicit owner-bound host external-stop verifier required')
    _text(verifier.verifier_id, 128)
    snapshot, evidence = _bounded(snapshot), _bounded(evidence)
    evidence_json = canonical({'snapshot': snapshot, 'evidence': evidence, 'verifier_id': verifier.verifier_id})
    evidence_hash = sha(json.loads(evidence_json))
    with closing(sqlite3.connect('file:' + journal.path + '?mode=ro', uri=True, timeout=2)) as c:
        previous = _previous(journal, c, principal, oid, epoch, snapshot, evidence_hash, verifier)
        if previous:
            return previous
        _validate_snapshot(journal, c, principal, oid, epoch, snapshot, now)
    _no_current_attempt(journal, principal, oid, epoch)
    _validate_evidence(snapshot, evidence, now)
    # Pass copies: a verifier must not change the evidence subsequently audited.
    if verifier.checker(json.loads(canonical(snapshot)), json.loads(canonical(evidence))) is not True:
        raise ValueError('Host verifier rejected external-stop evidence')
    with journal.tx() as c:
        previous = _previous(journal, c, principal, oid, epoch, snapshot, evidence_hash, verifier)
        if previous:
            return previous
        commit_now = now + max(0, time.monotonic() - started)
        _validate_snapshot(journal, c, principal, oid, epoch, snapshot, commit_now)
        _validate_evidence(snapshot, evidence, commit_now)
        _no_current_attempt(journal, principal, oid, epoch)
        c.execute(SCHEMA)  # Explicit successful recovery only, never startup.
        c.execute("INSERT INTO v2_external_stops VALUES (?,?,?,'reviewed_external_stop',?,?,?,?,?,?)",
                  (oid, epoch, snapshot['binding']['state'], PROFILE, verifier.verifier_id,
                   snapshot['snapshot_sha256'], evidence_hash, evidence_json, commit_now))
        journal._checkpoint('external_stop_written')
        if c.execute('DELETE FROM v2_claims WHERE operation_id=? AND fencing_epoch=?', (oid, epoch)).rowcount != 1:
            raise ValueError('Original claim changed during recovery')
        journal._checkpoint('external_stop_claim_released')
        return _result(recorded(c, oid, epoch), False)
