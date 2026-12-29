"""Rejected and stopped desktop input: proven failures, never silent success.

All endpoint responses are synthetic; no desktop or device is contacted.
"""
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest

from broker_v2.adapters.windows.actions import MAX_NATIVE_BATCH_STEPS
from broker_v2.contract import DESKTOP_VERSION, ExecutorBinding, sha
from broker_v2.desktop_contract import validate_desktop_arguments
from broker_v2.input_evidence import (BATCH_SOURCE, SESSION_SOURCE, batch_child_request, batch_digest,
                                      batch_evidence, input_evidence, post_capture_request)
from broker_v2.journal import QueueJournal
from broker_v2.verification import ProbeBinding
from tests.broker_v2.fixtures.journal_context import OWNER, BIND, GRANT, NOW, request

SURFACE = 'd'*64
MOVE = dict(session_id='a'*32, capture_id='b'*32, topology_revision='c'*64,
            action='mouse_move', arguments=dict(x=1, y=1))
BATCH = dict(MOVE, action='batch', post_capture=dict(monitor_id='primary'), arguments=dict(steps=[
    dict(id='first', action='mouse_move', arguments=dict(x=1, y=1)),
    dict(id='second', action='mouse_move', arguments=dict(x=2, y=2))]))


def checker(original, facts):
    return input_evidence(original, facts) or batch_evidence(original, facts)


def step_facts(original, *, rejected):
    args = original['arguments']
    facts = dict(source=SESSION_SOURCE, independent=False, ui_verified=False, automatic_replay=False,
                 request_id=original['request_id'], device_id=original['device_id'], operation='visual_input',
                 receipt_sequence=3, receipt_spec_hash='e'*64,
                 **{key: args[key] for key in ('session_id', 'capture_id', 'topology_revision', 'action')})
    if rejected:
        return dict(facts, kind='native_input_rejected', status='input_rejected', input_not_sent=True,
                    session_retained=True, recovery_code='monitor_target_unobserved')
    return dict(facts, kind='native_input_completed', status='input_completed', native_input_completed=True)


def stopped_batch(original):
    """The first step ran and was observed again; the second was refused."""
    args = original['arguments']
    first = batch_child_request(original, 0, args['capture_id'], args['topology_revision'])
    fresh = dict(ok=True, request_id=post_capture_request(first)['request_id'], receipt_spec_hash='1'*64,
                 capture_id='2'*32, surface_sha256=SURFACE, topology_revision=args['topology_revision'],
                 image_sha256='3'*64, receipt_sequence=4, image_received=True, png_verified=True)
    second = batch_child_request(original, 1, fresh['capture_id'], fresh['topology_revision'])
    return dict(source=BATCH_SOURCE, batch_sha256=batch_digest(original), request_id=original['request_id'],
                device_id='pc', operation='visual_input', session_id=args['session_id'], independent=False,
                ui_verified=False, automatic_replay=False, surface_identity_verified=False,
                initial_surface_sha256=SURFACE, kind='native_batch_stopped', status='batch_stopped',
                stop_reason='input_rejected', steps=[
                    dict(id='first', phase_facts=step_facts(first, rejected=False), post_capture=fresh),
                    dict(id='second', phase_facts=step_facts(second, rejected=True))])


def failed_refresh(original):
    """The first step ran, but the picture that should follow it never arrived."""
    args = original['arguments']
    first = batch_child_request(original, 0, args['capture_id'], args['topology_revision'])
    failed = dict(ok=False, status='refresh_failed', code='computer_post_capture_failed',
                  request_id=post_capture_request(first)['request_id'], action_request_id=first['request_id'],
                  automatic_replay=False, ui_verified=False)
    return dict(stopped_batch(original), stop_reason='refresh_failed', steps=[
        dict(id='first', phase_facts=step_facts(first, rejected=False), post_capture=failed)])


def batch_request(arguments):
    return dict(request(operation='visual_input', arguments=arguments), version=DESKTOP_VERSION)


class InputRejectionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)/'journal.sqlite'
        self.journal = QueueJournal(self.path, evidence_checker=checker)
        self.probe = ProbeBinding('owner', 'pc', 'a'*64, 'synthetic-input-probe')

    def ready(self, arguments=MOVE, *, state='VERIFYING', success=False):
        original = dict(request(operation='visual_input', arguments=arguments), version=DESKTOP_VERSION)
        grant = replace(GRANT, operations=GRANT.operations | {'visual_input'})
        oid = self.journal.submit_verified(original, OWNER, BIND, grant, NOW)
        epoch = self.journal.claim(OWNER, oid, NOW+1, BIND, grant, NOW)
        self.journal.transition(OWNER, oid, epoch, 'RUNNING')
        status = self.journal.status(OWNER, oid)
        result = dict(operation_id=oid, request_id=status['request_id'], spec_sha256=status['spec_sha256'],
                      device_id='pc', ok=success, exit_code=0 if success else 1)
        executor = ExecutorBinding('owner', 'pc', 'a'*64, 'fixture-session', 'fixture-boot')
        for sequence, stage in enumerate(('ACCEPTED', 'STARTED', 'FINISHED'), 1):
            self.journal.receipt(OWNER, oid, executor, dict(
                request_id=status['request_id'], spec_hash=status['spec_sha256'], device='pc', stage=stage,
                session=executor.session, boot=executor.boot, sequence=sequence, result_hash=sha(result)))
        self.journal.transition(OWNER, oid, epoch, state)
        challenge = self.journal.begin_probe(OWNER, oid, epoch, self.probe, NOW+2)
        facts = (stopped_batch(original) if arguments['action'] == 'batch'
                 else step_facts(original, rejected=not success))
        proof = dict(nonce=challenge['nonce'], operation_id=oid, request_id=status['request_id'],
                     spec_sha256=status['spec_sha256'], device_id='pc', recorded_epoch=NOW+3, facts=facts)
        return oid, epoch, result, proof

    def finish(self, values, *, rejected):
        oid, epoch, result, proof = values
        return self.journal.finalize_verified(OWNER, oid, epoch, self.probe, proof, result, NOW+4,
                                              rejected=rejected)

    def held(self, oid):
        with closing(sqlite3.connect(self.path)) as c:
            return c.execute('SELECT count(*) FROM v2_claims WHERE operation_id=?', (oid,)).fetchone()[0]

    def test_proven_rejection_fails_the_operation_and_releases_its_claim(self):
        values = self.ready()
        self.assertEqual(self.finish(values, rejected=True)['state'], 'FAILED')
        self.assertEqual(self.held(values[0]), 0)
        self.assertTrue(self.finish(values, rejected=True)['replayed'])
        reopened = QueueJournal(self.path, evidence_checker=checker)
        self.assertEqual(reopened.status(OWNER, values[0])['state'], 'FAILED')

    def test_rejection_can_never_be_recorded_as_success(self):
        values = self.ready()
        with self.assertRaisesRegex(ValueError, 'distinct'):
            self.finish(values, rejected=False)
        self.assertEqual(self.journal.status(OWNER, values[0])['state'], 'VERIFYING')
        self.assertEqual(self.held(values[0]), 1)

    def test_success_still_completes_and_cannot_be_marked_rejected(self):
        values = self.ready(success=True)
        with self.assertRaisesRegex(ValueError, 'distinct'):
            self.finish(values, rejected=True)
        self.assertEqual(self.finish(values, rejected=False)['state'], 'COMPLETED')

    def test_forged_rejection_neither_consumes_the_challenge_nor_releases_the_claim(self):
        values = self.ready()
        oid, epoch, result, proof = values
        for delta in (dict(input_not_sent=False), dict(session_retained=False), dict(recovery_code='other'),
                      dict(capture_id='f'*32), dict(automatic_replay=True), dict(source='other')):
            forged = dict(proof, facts=dict(proof['facts'], **delta))
            with self.subTest(delta=delta), self.assertRaisesRegex(ValueError, 'current native input rejection'):
                self.finish((oid, epoch, result, forged), rejected=True)
            self.assertEqual(self.held(oid), 1)
        self.assertEqual(self.finish(values, rejected=True)['state'], 'FAILED')

    def test_unknown_operation_cannot_be_rewritten_by_a_rejection(self):
        values = self.ready(state='UNKNOWN')
        with self.assertRaisesRegex(ValueError, 'current native input rejection'):
            self.finish(values, rejected=True)
        self.assertEqual(self.journal.status(OWNER, values[0])['state'], 'UNKNOWN')
        self.assertEqual(self.held(values[0]), 1)

    def test_batch_stopped_by_a_refused_step_is_a_proven_failure(self):
        values = self.ready(BATCH)
        self.assertEqual(self.finish(values, rejected=True)['state'], 'FAILED')
        self.assertEqual(self.held(values[0]), 0)

    def test_altered_batch_evidence_is_refused(self):
        oid, epoch, result, proof = self.ready(BATCH)
        facts = proof['facts']
        first, second = facts['steps']
        cases = {
            'other batch': dict(batch_sha256='f'*64),
            'wrong stop reason': dict(stop_reason='refresh_failed'),
            'hidden refusal': dict(steps=[first]),
            'swapped steps': dict(steps=[second, first]),
            'stale capture': dict(steps=[dict(first, post_capture=dict(first['post_capture'], capture_id='9'*32)), second]),
            'step after a stop': dict(steps=[dict(first, post_capture=dict(ok=False)), second]),
        }
        for name, delta in cases.items():
            forged = dict(proof, facts=dict(facts, **delta))
            with self.subTest(name), self.assertRaisesRegex(ValueError, 'current native input rejection'):
                self.finish((oid, epoch, result, forged), rejected=True)
        self.assertEqual(self.held(oid), 1)

    def test_failed_refresh_with_a_bound_record_is_a_proven_failure(self):
        oid, epoch, result, proof = self.ready(BATCH)
        proof = dict(proof, facts=failed_refresh(batch_request(BATCH)))
        self.assertEqual(self.finish((oid, epoch, result, proof), rejected=True)['state'], 'FAILED')
        self.assertEqual(self.held(oid), 0)

    def test_incomplete_refresh_failure_keeps_the_claim(self):
        oid, epoch, result, proof = self.ready(BATCH)
        facts = failed_refresh(batch_request(BATCH))
        step = facts['steps'][0]
        failed = step['post_capture']
        cases = [dict(ok=False), dict(failed, request_id='f'*32), dict(failed, action_request_id='f'*32),
                 dict(failed, automatic_replay=True), dict(failed, status='other'), dict(failed, code=''),
                 dict(failed, unexpected=1)]
        cases += [{key: value for key, value in failed.items() if key != missing} for missing in failed]
        for post_capture in cases:
            forged = dict(proof, facts=dict(facts, steps=[dict(step, post_capture=post_capture)]))
            with self.subTest(post_capture=post_capture), self.assertRaisesRegex(
                    ValueError, 'current native input rejection'):
                self.finish((oid, epoch, result, forged), rejected=True)
            self.assertEqual(self.held(oid), 1)
        self.assertEqual(self.journal.status(OWNER, oid)['state'], 'VERIFYING')

    def test_every_admitted_batch_length_can_be_verified(self):
        def batch(length):
            return dict(BATCH, arguments=dict(steps=[
                dict(id=f'step{n}', action='mouse_move', arguments=dict(x=n, y=1)) for n in range(length)]))
        for length in range(1, MAX_NATIVE_BATCH_STEPS + 1):
            with self.subTest(length=length):
                original = batch_request(batch(length))
                child = batch_child_request(original, 0, BATCH['capture_id'], BATCH['topology_revision'])
                facts = dict(stopped_batch(batch_request(BATCH)), batch_sha256=batch_digest(original),
                             steps=[dict(id='step0', phase_facts=step_facts(child, rejected=True))])
                self.assertTrue(batch_evidence(original, facts))
        with self.assertRaisesRegex(ValueError, 'invalid_batch_length'):
            validate_desktop_arguments('visual_input', batch(MAX_NATIVE_BATCH_STEPS + 1))
        validate_desktop_arguments('visual_input', batch(MAX_NATIVE_BATCH_STEPS))


if __name__ == '__main__':
    unittest.main()
