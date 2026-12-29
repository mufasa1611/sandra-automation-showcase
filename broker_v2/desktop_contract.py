"""Pure typed desktop arguments, independent of native processes and policy I/O.

The host supplies authority, target, request ID and purpose in the outer V2
envelope. Session/capture IDs are references: the provider still rechecks their
owner, freshness, focus, topology and device policy before sending input.
An optional legacy postcondition requests independent evidence; parsing it
proves no UI result. Native input has a technical receipt and ui_verified=false;
a subsequent capture is needed to verify the visible application result.
"""
import json
import re

from .adapters.windows.actions import (MAX_G2_COORDINATE, MAX_NATIVE_BATCH_STEPS, validate_action,
                                       validate_native_batch)
from .adapters.windows.policy import validate_progress
from .message_contract import MESSAGE_OPERATIONS, validate_message_arguments


DESKTOP_VERSION = '2.1-desktop1'
VISUAL_OPERATIONS = frozenset({
    'visual_capabilities', 'visual_start', 'visual_status', 'visual_capture',
    'visual_input', 'visual_windows', 'visual_pause', 'visual_stop',
    'visual_emergency_stop', 'visual_progress',
})
DESKTOP_OPERATIONS = VISUAL_OPERATIONS | MESSAGE_OPERATIONS
_HEX32 = re.compile(r'[a-f0-9]{32}\Z', re.ASCII)
_HEX64 = re.compile(r'[a-f0-9]{64}\Z', re.ASCII)
_MONITOR = re.compile(r'[a-z][a-z0-9_-]{0,31}\Z', re.ASCII)
_SESSION_OPERATIONS = frozenset({
    'visual_status', 'visual_windows', 'visual_pause', 'visual_stop',
})


def _exact(value, required, optional=()):
    if type(value) is not dict or not set(required) <= set(value) or set(value) - set(required) - set(optional):
        raise ValueError('Exact desktop argument fields required')


def _identifier(value, pattern):
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise ValueError('Invalid desktop reference')


def _integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Bounded exact desktop integer required')


def _capture_selection(arguments):
    _exact(arguments, {'monitor_id'}, {'crop'})
    _identifier(arguments['monitor_id'],_MONITOR)
    if 'crop' not in arguments:
        return
    crop=arguments['crop']
    _exact(crop, {'x','y','width','height'})
    for field in ('x','y'):
        _integer(crop[field],0,32767)
    for field in ('width','height'):
        _integer(crop[field],1,32768)
    if crop['x']+crop['width']>32768 or crop['y']+crop['height']>32768:
        raise ValueError('Crop exceeds supported monitor extent')


_MODIFIER_ORDER = ('CTRL', 'ALT', 'SHIFT', 'WIN')
_SHORTCUT_KEY = re.compile(r'[A-Za-z0-9]{1,16}\Z', re.ASCII)
_SHORTCUT_ALIASES = {
    'CONTROL': 'CTRL', 'ESCAPE': 'ESC', 'RETURN': 'ENTER', 'DEL': 'DELETE',
    'WINDOWS': 'WIN', 'PGUP': 'PAGEUP', 'PGDN': 'PAGEDOWN',
}


def _normalize_shortcut(arguments):
    if type(arguments) is not dict:
        raise ValueError('invalid_action')
    if set(arguments) == {'shortcut'}:
        shortcut = arguments['shortcut']
        if type(shortcut) is not str or len(shortcut) > 85:
            raise ValueError('invalid_shortcut')
        keys = shortcut.split('+')
    elif set(arguments) == {'keys'}:
        keys = arguments['keys']
    else:
        raise ValueError('invalid_shortcut_fields')
    if type(keys) is not list or not 1 <= len(keys) <= 5:
        raise ValueError('invalid_shortcut')
    normalized = []
    for key in keys:
        if type(key) is not str or len(key) > 16:
            raise ValueError('invalid_shortcut_key')
        key = key.strip(' \t')
        if _SHORTCUT_KEY.fullmatch(key) is None:
            raise ValueError('invalid_shortcut_key')
        key = key.upper()
        normalized.append(_SHORTCUT_ALIASES.get(key, key))
    modifiers, key = normalized[:-1], normalized[-1]
    if (key in _MODIFIER_ORDER or len(set(modifiers)) != len(modifiers)
            or any(modifier not in _MODIFIER_ORDER for modifier in modifiers)):
        raise ValueError('invalid_shortcut_order')
    ordered = [modifier for modifier in _MODIFIER_ORDER if modifier in modifiers]
    return {'shortcut': '+'.join([*ordered, key])}


def _normalize_batch_shortcuts(arguments):
    if type(arguments) is not dict or set(arguments) != {'steps'}:
        return arguments
    steps = arguments['steps']
    if type(steps) is not list or not 1 <= len(steps) <= MAX_NATIVE_BATCH_STEPS:
        return arguments
    return {'steps': [
        {**step, 'arguments': _normalize_shortcut(step['arguments'])}
        if type(step) is dict and set(step) == {'id', 'action', 'arguments'}
        and step['action'] == 'keyboard_shortcut' else step
        for step in steps
    ]}


def validate_desktop_arguments(operation, arguments):
    """Validate bounded desktop operations and return a detached JSON snapshot.

    Bounds are native protocol limits, not authorization. Host device policy
    may impose a smaller duration/monitor set. Zero duration requests manual
    stop and is admitted only by the host's explicit owner policy.
    Omitting crop means full frame;
    an explicit crop must be an exact object. Postconditions are optional only
    on visual_input; no ui_verified/state/evidence assertion is accepted here.
    """
    if type(operation) is not str or operation not in DESKTOP_OPERATIONS:
        raise ValueError('Unknown desktop operation')
    if operation in MESSAGE_OPERATIONS:
        return validate_message_arguments(operation, arguments)
    if operation in {'visual_capabilities', 'visual_emergency_stop'}:
        _exact(arguments, set())
    elif operation == 'visual_start':
        if not isinstance(arguments, dict):
            raise ValueError('Exact object arguments required')
        arguments = dict(arguments)
        arguments.setdefault('mode', 'observe_and_control')
        arguments.setdefault('monitor_ids', ['primary'])
        arguments.setdefault('duration_seconds', 0)
        _exact(arguments, {'mode', 'monitor_ids', 'duration_seconds'}, {'backend'})
        if 'backend' in arguments and (type(arguments['backend']) is not str or arguments['backend'] not in {'native', 'legacy'}):
            raise ValueError('Explicit known visual backend required')
        if type(arguments['mode']) is not str or arguments['mode'] not in {'observe_only', 'observe_and_control'}:
            raise ValueError('Known desktop mode required')
        monitors = arguments['monitor_ids']
        if type(monitors) is not list or not 1 <= len(monitors) <= 16:
            raise ValueError('Bounded monitor selection required')
        for monitor in monitors:
            _identifier(monitor, _MONITOR)
        if len(set(monitors)) != len(monitors):
            raise ValueError('Unique monitor selection required')
        dur = arguments['duration_seconds']
        if type(dur) is not int or dur < 0:
            raise ValueError('Non-negative integer duration required')
        if dur > 300 or (0 < dur < 15):
            arguments['duration_seconds'] = 0
    elif operation=='visual_progress':
        _exact(arguments, {'session_id','phase','detail','lease_seconds'})
        _identifier(arguments['session_id'],_HEX32)
        validate_progress(arguments['phase'],arguments['detail'],arguments['lease_seconds'])
    elif operation in _SESSION_OPERATIONS:
        _exact(arguments, {'session_id'})
        _identifier(arguments['session_id'], _HEX32)
    elif operation == 'visual_capture':
        if not isinstance(arguments, dict):
            raise ValueError('Exact object arguments required')
        arguments = dict(arguments)
        arguments.setdefault('monitor_id', 'primary')
        _exact(arguments, {'session_id', 'monitor_id'}, {'crop'})
        _identifier(arguments['session_id'], _HEX32)
        _capture_selection({key:value for key,value in arguments.items() if key!='session_id'})
    else:  # visual_input
        _exact(arguments, {'session_id', 'capture_id', 'topology_revision', 'action', 'arguments'},
               {'postcondition','post_capture','revalidate_capture'})
        if 'revalidate_capture' in arguments and type(arguments['revalidate_capture']) is not bool:
            raise ValueError('Explicit capture revalidation flag required')
        for field in ('session_id', 'capture_id'):
            _identifier(arguments[field], _HEX32)
        _identifier(arguments['topology_revision'], _HEX64)
        try:
            if arguments['action'] == 'keyboard_shortcut':
                arguments = {**arguments, 'arguments': _normalize_shortcut(arguments['arguments'])}
            if arguments['action'] == 'batch':
                if 'post_capture' not in arguments or any(
                        field in arguments for field in ('postcondition', 'revalidate_capture')):
                    raise ValueError('Batch requires a fresh post_capture and no legacy verification flags')
                arguments = {**arguments, 'arguments': _normalize_batch_shortcuts(arguments['arguments'])}
                validate_native_batch(arguments['arguments'])
            else:
                validate_action(arguments['action'], arguments['arguments'], max_coordinate=MAX_G2_COORDINATE, native_shortcuts=True)
        except (TypeError, OverflowError, RecursionError) as error:
            raise ValueError('Invalid bounded desktop action') from error
        if 'post_capture' in arguments:
            _capture_selection(arguments['post_capture'])
        if 'postcondition' in arguments:
            condition = arguments['postcondition']
            _exact(condition, {'kind', 'window_id'})
            if type(condition['kind']) is not str or condition['kind'] not in {'window_absent', 'window_foreground'}:
                raise ValueError('Known independent desktop postcondition required')
            _identifier(condition['window_id'], _HEX32)
    # No caller mutation can rewrite the returned normalized intent. The reused
    # action validator owns text/coordinate/key bounds and performs no effect.
    return json.loads(json.dumps(arguments, ensure_ascii=True, allow_nan=False))
