"""Action receipts in the existing authoritative database; no scheduler or lease.

Persist a digest before dispatch. An interrupted dispatch is never repeated,
including after process restart. Text and pixels are never stored here.
"""
import hashlib
import json
import time


FIELDS = {
    'mouse_move': {'x','y'},
    'mouse_click': {'x','y','button','clicks'},
    'mouse_scroll': {'x','y','scroll_y','scroll_x'},
    'mouse_drag': {'x','y','end_x','end_y'},
    'keyboard_type': {'text'},
    'keyboard_shortcut': {'shortcut'},
    'keyboard_layout': {'language'},
    'window_focus': {'window_id'},
    'window_state': {'window_id','state'},
    'window_move': {'window_id','monitor_id','x','y','width','height'},
    'mouse_button': {'x','y','button','pressed'},
    'key_event': {'key','pressed'},
}
OPTIONAL={'mouse_drag':{'end_capture_id','button'}}


MAX_LEGACY_COORDINATE = 1600
MAX_G2_COORDINATE = 8192


def validate_action(action, arguments, *, max_coordinate=MAX_LEGACY_COORDINATE, image_size=None, native_shortcuts=False):
    from .policy import KEYBOARD_LANGUAGES, MAX_TEXT_SCALARS, allows_shortcut
    if type(max_coordinate) is not int or not 1 <= max_coordinate <= MAX_G2_COORDINATE:
        raise ValueError('invalid_coordinate_limit')
    if image_size is not None:
        if (type(image_size) is not tuple or len(image_size) != 2
                or any(type(dim) is not int or not 1 <= dim <= max_coordinate for dim in image_size)):
            raise ValueError('invalid_image_bounds')
        if action == 'mouse_drag' and type(arguments) is dict and 'end_capture_id' in arguments:
            raise ValueError('cross_capture_drag_separate')
    if (type(action) is not str or action not in FIELDS or type(arguments) is not dict
            or not FIELDS[action] <= set(arguments) or set(arguments)-FIELDS[action]-OPTIONAL.get(action,set())):
        raise ValueError('invalid_action')
    width_limit = image_size[0] if image_size is not None else max_coordinate
    height_limit = image_size[1] if image_size is not None else max_coordinate
    for key in ('x','y','end_x','end_y'):
        limit = width_limit if key.endswith('x') else height_limit
        if action.startswith('mouse_') and key in arguments and (type(arguments[key]) is not int or not 0 <= arguments[key] < limit):
            raise ValueError('invalid_coordinates')
    if action == 'mouse_click' and (arguments['button'] not in ('left','right','middle')
            or type(arguments['clicks']) is not int or arguments['clicks'] not in (1,2)):
        raise ValueError('invalid_button')
    if action in ('mouse_button','key_event') and type(arguments['pressed']) is not bool:
        raise ValueError('invalid_key_state')
    if action=='mouse_button' and arguments['button'] not in ('left','right','middle'):
        raise ValueError('invalid_button')
    if action=='mouse_drag':
        import re
        if 'button' in arguments and arguments['button'] not in ('left','right'):
            raise ValueError('invalid_button')
        if 'end_capture_id' in arguments and (type(arguments['end_capture_id']) is not str or not re.fullmatch('[a-f0-9]{32}',arguments['end_capture_id'])):
            raise ValueError('invalid_capture')
    if action=='key_event':
        import re
        key=arguments['key']
        named={'CTRL','ALT','SHIFT','WIN','TAB','ENTER','ESC','HOME','END','BACKSPACE','DELETE',
               'PAGEUP','PAGEDOWN','UP','DOWN','LEFT','RIGHT','SPACE','INSERT','CAPSLOCK',
               'IME_CONVERT','IME_NONCONVERT','KANA'}
        if type(key) is not str or not (key in named or re.fullmatch('[A-Z0-9]|F(?:[1-9]|1[0-9]|2[0-4])',key)):
            raise ValueError('invalid_key')
    if action == 'mouse_scroll' and any(type(arguments[k]) is not int or not -1200 <= arguments[k] <= 1200 for k in ('scroll_y','scroll_x')):
        raise ValueError('invalid_scroll')
    if action == 'keyboard_shortcut' and not allows_shortcut(arguments['shortcut'], native=native_shortcuts):
        raise ValueError('shortcut_denied')
    if action=='keyboard_layout' and (type(arguments['language']) is not str or arguments['language'] not in KEYBOARD_LANGUAGES):
        raise ValueError('invalid_keyboard_language')
    if action == 'keyboard_type':
        text=arguments['text']
        if (type(text) is not str or not 1 <= len(text) <= MAX_TEXT_SCALARS
                or any((ord(c)<32 and c not in '\n\t') or 0xd800 <= ord(c) <= 0xdfff for c in text)
                or len(text.encode('utf-16-le'))//2 > 2000):
            raise ValueError('invalid_text')
    if action.startswith('window_'):
        import re
        if type(arguments['window_id']) is not str or not re.fullmatch('[0-9a-f]{32}',arguments['window_id']):
            raise ValueError('invalid_window_id')
    if action == 'window_state' and arguments['state'] not in ('minimize','maximize','restore'):
        raise ValueError('invalid_window_state')
    if action == 'window_move':
        import re
        if type(arguments['monitor_id']) is not str or not re.fullmatch('[a-z][a-z0-9_-]{0,31}',arguments['monitor_id']):
            raise ValueError('invalid_monitor')
        for key in ('x','y','width','height'):
            if type(arguments[key]) is not int or not 0 <= arguments[key] <= 32768:
                raise ValueError('invalid_window_geometry')
        if not arguments['width'] or not arguments['height']:
            raise ValueError('invalid_window_geometry')
    return arguments


# One limit for admitting a batch and for checking its evidence: a batch that is
# accepted must also be verifiable.
MAX_NATIVE_BATCH_STEPS = 10
NATIVE_BATCH_ACTIONS = frozenset({
    'mouse_move', 'mouse_click', 'mouse_drag', 'mouse_scroll',
    'keyboard_type', 'keyboard_shortcut',
})
NATIVE_BATCH_SHORTCUTS = frozenset({
    'CTRL+A', 'CTRL+C', 'CTRL+V', 'CTRL+X', 'CTRL+Z', 'CTRL+Y',
    'TAB', 'SHIFT+TAB', 'HOME', 'END', 'BACKSPACE', 'DELETE',
    'UP', 'DOWN', 'LEFT', 'RIGHT', 'CTRL+HOME', 'CTRL+END',
    'CTRL+LEFT', 'CTRL+RIGHT', 'SHIFT+HOME', 'SHIFT+END',
    'SHIFT+LEFT', 'SHIFT+RIGHT', 'SHIFT+UP', 'SHIFT+DOWN',
    'CTRL+SHIFT+HOME', 'CTRL+SHIFT+END', 'CTRL+SHIFT+LEFT', 'CTRL+SHIFT+RIGHT',
    'ENTER', 'ESC',
})


def validate_native_batch(arguments):
    """Bound a preplanned script; this is not proof of window/UI continuity.

    All steps are validated before any dispatch. Window transitions belong in
    a separate request after inspecting the preceding fresh observation.
    """
    import re
    if type(arguments) is not dict or set(arguments) != {'steps'}:
        raise ValueError('invalid_batch_arguments')
    steps = arguments['steps']
    if type(steps) is not list or not 1 <= len(steps) <= MAX_NATIVE_BATCH_STEPS:
        raise ValueError('invalid_batch_length')
    ids = set()
    for index, step in enumerate(steps):
        if type(step) is not dict or set(step) != {'id', 'action', 'arguments'}:
            raise ValueError('invalid_batch_step')
        ident, action, values = step['id'], step['action'], step['arguments']
        if (type(ident) is not str or re.fullmatch(r'[A-Za-z0-9_-]{1,32}', ident) is None
                or ident in ids):
            raise ValueError('invalid_batch_step_id')
        ids.add(ident)
        if type(action) is not str or action not in NATIVE_BATCH_ACTIONS:
            raise ValueError('unsupported_batch_action')
        validate_action(action, values, max_coordinate=MAX_G2_COORDINATE)
        if 'end_capture_id' in values:
            raise ValueError('batch_cross_capture_unsupported')
        if action == 'keyboard_type' and any(c in values['text'] for c in '\n\t'):
            raise ValueError('batch_text_navigation_unsupported')
        if action == 'keyboard_shortcut':
            shortcut = values['shortcut']
            if (shortcut not in NATIVE_BATCH_SHORTCUTS
                    or shortcut in {'ENTER', 'ESC'} and index != len(steps) - 1):
                raise ValueError('batch_shortcut_navigation_unsupported')
    return arguments


class ActionReceipts:
    def __init__(self, *, connection_factory):
        if not callable(connection_factory):
            raise TypeError('A raw receipt connection factory is required')
        # Yield raw sqlite3.Row connections without an active transaction.
        # claim() begins its own transaction; QueueJournal.tx is incompatible.
        self._connect = connection_factory
    @staticmethod
    def _initialize(db):
        db.execute('''CREATE TABLE IF NOT EXISTS visual_action_receipts (
                actor TEXT NOT NULL, request_id TEXT NOT NULL, session_id TEXT NOT NULL,
                device_id TEXT NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL,
                result TEXT, created_at REAL NOT NULL, finished_at REAL,
                PRIMARY KEY(actor,request_id))''')

    @staticmethod
    def digest(payload):
        return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()

    def get(self, actor, request_id):
        with self._connect() as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='visual_action_receipts'").fetchone():
                return None
            row=db.execute('SELECT * FROM visual_action_receipts WHERE actor=? AND request_id=?',(actor,request_id)).fetchone()
        if row is None:
            return None
        return {'digest':row['digest'],'result':json.loads(row['result']) if row['result'] else {
            'ok':False,'code':'outcome_uncertain','action_status':'outcome_unknown',
            'session_id':row['session_id'],'device_id':row['device_id'],'request_id':request_id,'ui_verified':False}}

    def claim(self,actor,request_id,session_id,device_id,digest):
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self._initialize(db)
            # This records an attempted effect, not a deferred device hold.
            changed=db.execute('INSERT OR IGNORE INTO visual_action_receipts VALUES (?,?,?,?,?,?,NULL,?,NULL)',
                (actor,request_id,session_id,device_id,digest,'dispatched',time.time())).rowcount
        return changed == 1

    def finish(self,actor,request_id,result):
        with self._connect() as db:
            changed=db.execute("UPDATE visual_action_receipts SET state=?,result=?,finished_at=? WHERE actor=? AND request_id=? AND state='dispatched'",
                (result['action_status'],json.dumps(result,sort_keys=True),time.time(),actor,request_id)).rowcount
        if changed != 1:
            raise RuntimeError('receipt_completion_conflict')
