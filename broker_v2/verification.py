"""Pure verification types and challenge operations on one QueueJournal.

Facts must come from a separately authorized independent observation. The host
supplies a pure postcondition checker; no default file/UI/provider is enabled.
"""
from dataclasses import dataclass
import json
import math
import secrets

from .contract import HEX32, canonical, sha, hex_value

@dataclass(frozen=True)
class ProbeBinding:
    owner: str
    device: str
    identity_sha256: str
    verifier_id: str
    role: str = 'read_only_device_probe'

def validate_execution_result(value,row, *, rejected=False):
    keys={'operation_id','request_id','spec_sha256','device_id','ok','exit_code'}
    if (not isinstance(value,dict) or set(value)!=keys or type(value['operation_id']) is not int
            or value['operation_id']!=row['id'] or value['request_id']!=row['request_id']
            or value['spec_sha256']!=row['spec_hash'] or value['device_id']!=row['device']
            or value['ok'] is not (not rejected) or type(value['exit_code']) is not int
            or value['exit_code'] != (1 if rejected else 0)):
        raise ValueError('Exact successful execution receipt payload required; never sufficient alone')

def verify_postcondition(checker, request, facts):
    if not callable(checker) or checker(request, facts) is not True:
        raise ValueError('An explicit host postcondition checker must accept independent facts')


def begin_probe(journal, principal, oid, epoch, probe, now):
    if type(now) not in (int, float) or not math.isfinite(now):
        raise ValueError('Finite server time required')
    with journal.tx() as c:
        r, b = journal._probe_context(c, principal, oid, epoch, probe)
        if r['state'] not in {'VERIFYING', 'UNKNOWN', 'REVIEW_REQUIRED'}:
            raise ValueError('Operation not awaiting verification')
        receipts = c.execute('SELECT stage,body,digest FROM v2_receipts WHERE operation_id=?', (oid,)).fetchall()
        if {v['stage'] for v in receipts} != {'ACCEPTED', 'STARTED', 'FINISHED'}:
            raise ValueError('Complete persisted receipt chain required')
        finished = next((v for v in receipts if v['stage'] == 'FINISHED'))
        nonce = secrets.token_hex(16)
        c.execute('INSERT INTO v2_probe_challenges VALUES (?,?,?,?,?,?,?,0)', (nonce, oid, epoch, probe.verifier_id, finished['digest'], now, now + 60))
        return {'nonce': nonce, 'expires_epoch': now + 60, 'operation_id': oid, 'fencing_epoch': epoch}

def finalize_verified(journal, principal, oid, epoch, probe, proof, execution_result, now, *, rejected=False):
    if type(rejected) is not bool:
        raise ValueError('Explicit verified outcome required')
    if type(now) not in (int, float) or not math.isfinite(now) or (not isinstance(proof, dict)) or (set(proof) != {'nonce', 'operation_id', 'request_id', 'spec_sha256', 'device_id', 'recorded_epoch', 'facts'}) or (len(canonical(proof).encode()) > 16384):
        raise ValueError('Bounded structured independent proof required')
    rejection_facts = (type(proof['facts']) is dict and proof['facts'].get('kind') in
                       {'native_input_rejected', 'native_batch_stopped'})
    if rejection_facts != rejected:
        raise ValueError('Success and rejected input proofs are distinct')
    hex_value(proof['nonce'], HEX32)
    h = sha({'proof': proof, 'execution_result': execution_result})
    with journal.tx() as c:
        r, b = journal._probe_context(c, principal, oid, epoch, probe)
        previous = c.execute('SELECT * FROM v2_verifications WHERE operation_id=?', (oid,)).fetchone()
        if previous:
            if previous['proof_hash'] != h:
                raise ValueError('Contradictory verification; cannot replace immutable proof')
            return {'state': r['state'], 'decision': previous['decision'], 'proof_sha256': h, 'replayed': True}
        if r['state'] not in {'VERIFYING', 'UNKNOWN', 'REVIEW_REQUIRED'}:
            raise ValueError('Invalid completion state')
        challenge = c.execute('SELECT * FROM v2_probe_challenges WHERE nonce=?', (proof['nonce'],)).fetchone()
        if not challenge or challenge['operation_id'] != oid or challenge['epoch'] != epoch or (challenge['verifier'] != probe.verifier_id) or challenge['consumed'] or (not challenge['issued'] <= now < challenge['expires']):
            raise ValueError('Stale/replayed/mismatched probe challenge')
        if proof['operation_id'] != oid or type(proof['operation_id']) is not int or proof['request_id'] != r['request_id'] or (proof['spec_sha256'] != r['spec_hash']) or (proof['device_id'] != r['device']) or (type(proof['recorded_epoch']) not in (float, int)) or (not math.isfinite(proof['recorded_epoch'])) or (not challenge['issued'] <= proof['recorded_epoch'] <= now):
            raise ValueError('Postcondition is not a fresh observation of this exact attempt')
        held = c.execute('SELECT fencing_epoch FROM v2_claims WHERE operation_id=?', (oid,)).fetchone()
        if not held or held['fencing_epoch'] != epoch:
            raise ValueError('No matching live claim')
        finished = c.execute("SELECT body,digest FROM v2_receipts WHERE operation_id=? AND stage='FINISHED'", (oid,)).fetchone()
        if not finished or finished['digest'] != challenge['finished_hash']:
            raise ValueError('Receipt changed since challenge')
        if rejected:
            # A stopped batch may contain completed inputs. Its independently
            # checked prefix never means the entire batch was not sent, and it
            # cannot rewrite an already UNKNOWN operation.
            from .dispatcher.computer_use_provider import session_evidence, batch_evidence
            request = json.loads(b['request_json'])
            facts = proof['facts']
            valid_rejection = (type(facts) is dict and (
                facts.get('kind') == 'native_input_rejected' and session_evidence(request, facts)
                or facts.get('kind') == 'native_batch_stopped' and batch_evidence(request, facts)))
            if (r['state'] != 'VERIFYING' or request.get('operation') != 'visual_input'
                    or not valid_rejection):
                raise ValueError('Exact current native input rejection proof required')
        validate_execution_result(execution_result, r, rejected=rejected)
        if json.loads(finished['body'])['result_hash'] != sha(execution_result):
            raise ValueError('Execution result does not match durable FINISHED receipt')
        verify_postcondition(journal.evidence_checker, json.loads(b['request_json']), proof['facts'])
        decision = 'verified_terminal' if r['state'] == 'VERIFYING' else 'verified_requires_review'
        terminal = 'FAILED' if rejected else 'COMPLETED'
        c.execute('INSERT INTO v2_verifications VALUES (?,?,?,?,?)', (oid, h, canonical({'proof': proof, 'execution_result': execution_result}), decision, proof['nonce']))
        journal._checkpoint('proof_written')
        if decision == 'verified_terminal':
            c.execute("UPDATE v2_operations SET state=? WHERE id=?", (terminal, oid))
            journal._checkpoint('state_written')
            c.execute('DELETE FROM v2_claims WHERE operation_id=? AND fencing_epoch=?', (oid, epoch))
            journal._checkpoint('claim_released')
            c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,?,?,?)", (oid, r['state'], terminal, canonical({'proof_sha256': h, 'verifier': probe.verifier_id})))
        c.execute('UPDATE v2_probe_challenges SET consumed=1 WHERE nonce=?', (proof['nonce'],))
        journal._checkpoint('verification_audited')
        return {'state': terminal if decision == 'verified_terminal' else r['state'], 'decision': decision, 'proof_sha256': h, 'replayed': False}
