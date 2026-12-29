"""Pure evidence checks for rejected and stopped desktop input.

Extracted from the private device provider: only the side-effect-free checks
that verification needs, without its transport, session or device code. A
checked record proves the technical outcome of an input request; it never
asserts that an application's visible result was reached.
"""
import hashlib
import re

from endpoint_protocol.contract import canonical_bytes
from .adapters.windows.actions import MAX_NATIVE_BATCH_STEPS
from .desktop_contract import validate_desktop_arguments

SESSION_SOURCE = 'endpoint-computer-session'
BATCH_SOURCE = 'endpoint-computer-batch'


def _hex(value, length):
    return type(value) is str and re.fullmatch('[a-f0-9]{%d}' % length, value) is not None


def _positive(value):
    return type(value) is int and value >= 1


def batch_digest(request):
    return hashlib.sha256(canonical_bytes(request)).hexdigest()


def batch_child_request(original, index, capture_id, topology):
    """Derive the exact single-step request that a batch step stands for."""
    args = original['arguments']
    step = args['arguments']['steps'][index]
    request_id = hashlib.sha256(b'sandra-native-batch-step-v1\0' + canonical_bytes(original)
                                + str(index).encode()).hexdigest()[:32]
    return dict(original, request_id=request_id, arguments=dict(
        session_id=args['session_id'], capture_id=capture_id, topology_revision=topology,
        action=step['action'], arguments=dict(step['arguments']),
        post_capture=dict(args['post_capture'])))


def post_capture_request(action):
    """Bind the follow-up ID to the exact frozen action and requested region."""
    args = action['arguments']
    capture = validate_desktop_arguments(
        'visual_capture', dict(args['post_capture'], session_id=args['session_id']))
    request_id = hashlib.sha256(b'sandra-post-capture-v1\0' + canonical_bytes(action)).hexdigest()[:32]
    return dict(action, operation='visual_capture', arguments=capture, request_id=request_id)


def input_evidence(request, facts):
    """Accept only a completed or rejected record of this exact single input."""
    try:
        args = request['arguments']
        if (type(facts) is not dict or request['operation'] != 'visual_input'
                or facts['source'] != SESSION_SOURCE
                or any(facts[key] is not False for key in ('independent', 'ui_verified', 'automatic_replay'))
                or any(facts[key] != request[key] for key in ('request_id', 'device_id', 'operation'))
                or any(facts[key] != args[key] for key in
                       ('session_id', 'capture_id', 'topology_revision', 'action'))
                or not _positive(facts['receipt_sequence'])
                or not _hex(facts['session_id'], 32)
                or not _hex(facts['receipt_spec_hash'], 64)):
            return False
        if facts['kind'] == 'native_input_rejected':
            return (facts['status'] == 'input_rejected' and facts['input_not_sent'] is True
                    and facts['session_retained'] is True
                    and facts['recovery_code'] == 'monitor_target_unobserved')
        return (facts['kind'] == 'native_input_completed' and facts['status'] == 'input_completed'
                and facts['native_input_completed'] is True)
    except (KeyError, TypeError, ValueError):
        return False


def _fresh_capture(child, fresh):
    return (fresh['ok'] is True and fresh['request_id'] == post_capture_request(child)['request_id']
            and _hex(fresh['capture_id'], 32)
            and all(_hex(fresh[key], 64) for key in
                    ('receipt_spec_hash', 'surface_sha256', 'topology_revision', 'image_sha256'))
            and _positive(fresh['receipt_sequence'])
            and fresh['image_received'] is True and fresh['png_verified'] is True)


def _failed_capture(child, failed):
    """Accept only a complete failure record bound to this step's own follow-up."""
    return (set(failed) == {'ok', 'status', 'code', 'request_id', 'action_request_id',
                            'automatic_replay', 'ui_verified'}
            and failed['ok'] is False and failed['status'] == 'refresh_failed'
            and type(failed['code']) is str and re.fullmatch('[a-z_]{1,96}', failed['code']) is not None
            and failed['request_id'] == post_capture_request(child)['request_id']
            and failed['action_request_id'] == child['request_id']
            and failed['automatic_replay'] is False and failed['ui_verified'] is False)


def batch_evidence(request, facts):
    """Bind every recorded step to the frozen batch and its fresh capture chain."""
    try:
        args = request['arguments']
        steps, records = args['arguments']['steps'], facts['steps']
        if (args['action'] != 'batch' or facts['source'] != BATCH_SOURCE
                or facts['batch_sha256'] != batch_digest(request)
                or any(facts[key] != request[key] for key in ('request_id', 'device_id', 'operation'))
                or facts['session_id'] != args['session_id']
                or any(facts[key] is not False for key in
                       ('independent', 'ui_verified', 'automatic_replay', 'surface_identity_verified'))
                or not _hex(facts['initial_surface_sha256'], 64)
                or not 1 <= len(records) <= len(steps) <= MAX_NATIVE_BATCH_STEPS):
            return False
        capture, topology = args['capture_id'], args['topology_revision']
        reason = 'completed'
        for index, record in enumerate(records):
            if reason != 'completed':
                return False  # nothing may be recorded after the step that stopped the batch
            child = batch_child_request(request, index, capture, topology)
            if record['id'] != steps[index]['id'] or not input_evidence(child, record['phase_facts']):
                return False
            if record['phase_facts']['kind'] == 'native_input_rejected':
                reason = 'input_rejected'
                continue
            fresh = record['post_capture']
            if fresh['ok'] is False:
                if not _failed_capture(child, fresh):
                    return False
                reason = 'refresh_failed'
                continue
            if not _fresh_capture(child, fresh):
                return False
            if (fresh['surface_sha256'] != facts['initial_surface_sha256']
                    or fresh['topology_revision'] != topology):
                reason = 'geometry_changed'
            capture, topology = fresh['capture_id'], fresh['topology_revision']
        complete = reason == 'completed' and len(records) == len(steps)
        return (facts['stop_reason'] == reason and (complete or reason != 'completed')
                and facts['kind'] == ('native_batch_completed' if complete else 'native_batch_stopped')
                and facts['status'] == ('batch_completed' if complete else 'batch_stopped'))
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
