"""Pure argument normalization for the frozen 13-operation V2 contract.

Extracted from the selected management/path/account validators. No policy file,
backend, plan, permission, generated script, network or execution code is loaded.
Accepting a bounded script string here does not execute it or make it authorized.
The internal contract additionally checks enrollment, scope, risk and host context.
"""
import base64
import re


OPERATIONS = frozenset({
    'file_read', 'file_write', 'file_mkdir', 'file_copy', 'file_move', 'file_delete',
    'local_user_rename', 'service_control', 'program_close', 'program_kill',
    'powershell', 'sleep', 'wake',
})
MAX_FILE = 65536
HASH = re.compile(r'[0-9a-f]{64}\Z')
_NAME = re.compile(r'[a-z][a-z0-9_-]{1,30}\Z')
_LOCAL_SID = re.compile(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}\Z')
_RESERVED_NAMES = frozenset({
    'administrator', 'administrateur', 'administrador', 'admin',
    'guest', 'gast', 'defaultaccount', 'wdagutilityaccount',
    'system', 'localsystem', 'networkservice', 'localservice',
    'root', 'public', 'everyone', 'users', 'administrators',
})
_SCHEMAS = {
    'file_read': ({'path'}, {'offset', 'length', 'expected_sha256'}),
    'file_write': ({'path', 'content_base64', 'expected_sha256'}, set()),
    'file_mkdir': ({'path'}, set()),
    'file_copy': ({'path', 'destination', 'expected_sha256'}, set()),
    'file_move': ({'path', 'destination', 'expected_sha256'}, set()),
    'file_delete': ({'path', 'expected_sha256'}, set()),
    'powershell': ({'script'}, {'timeout_seconds'}),
    'program_close': ({'pid', 'start_time'}, set()),
    'program_kill': ({'pid', 'start_time'}, set()),
    'service_control': ({'name', 'action'}, set()),
}
_WRITES = OPERATIONS - {'file_read', 'sleep', 'wake'}


def _relative_path(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 1024:
        raise ValueError('Invalid relative path')
    if any(ord(c) < 32 or c in ':*?"<>|' for c in value):
        raise ValueError('Invalid Windows path characters')
    if value.startswith(('/', '\\')) or value.endswith(('/', '\\')):
        raise ValueError('Absolute or ambiguous path')
    parts = re.split(r'[/\\]', value)
    if any(p in ('', '.', '..') or p.endswith((' ', '.')) for p in parts):
        raise ValueError('Traversal or ambiguous path')
    if any(p.split('.')[0].casefold() in {
            'con', 'prn', 'aux', 'nul',
            *(f'com{i}' for i in range(1, 10)), *(f'lpt{i}' for i in range(1, 10)),
    } for p in parts):
        raise ValueError('Windows reserved name')
    return '\\'.join(parts)


def path(value):
    """Preserve the pre-resource-validator drive/path normalization."""
    if not isinstance(value, str) or not re.match(r'^[A-Za-z]:[\\/]', value):
        raise ValueError('Use an absolute local Windows drive path; no UNC/device paths')
    if len(value) == 3:
        return value[0].upper() + ':\\'
    return value[0].upper() + ':\\' + _relative_path(value[3:])


def _rename(arguments):
    if set(arguments) != {'username', 'expected_sid', 'new_username'}:
        raise ValueError('Unexpected local account arguments')
    username = arguments['username']
    if not isinstance(username, str):
        raise ValueError('Invalid local username')
    username = username.lower()
    if not _NAME.fullmatch(username) or username in _RESERVED_NAMES:
        raise ValueError('Protected or invalid local username')
    sid = arguments['expected_sid']
    if not isinstance(sid, str) or not _LOCAL_SID.fullmatch(sid):
        raise ValueError('An exact local user SID is required')
    if int(sid.rsplit('-', 1)[-1]) in (500, 501, 503, 504):
        raise ValueError('Protected built-in SID')
    proposed = arguments['new_username']
    if not isinstance(proposed, str) or not _NAME.fullmatch(proposed.lower()):
        raise ValueError('Invalid new local username')
    proposed = proposed.lower()
    if proposed in _RESERVED_NAMES or proposed == username:
        raise ValueError('Protected or unchanged username')
    return {'username': username, 'expected_sid': sid, 'new_username': proposed}


def validate(operation, arguments):
    """Return the frozen normalized argument object; never perform an effect."""
    if not isinstance(operation, str) or operation not in OPERATIONS or not isinstance(arguments, dict):
        raise ValueError('Unknown operation or invalid arguments')
    if operation in {'sleep', 'wake'}:
        if arguments:
            raise ValueError('Power arguments must be empty in draft2')
        return {}
    if operation == 'local_user_rename':
        return _rename(arguments)
    required, optional = _SCHEMAS[operation]
    if not required <= arguments.keys() or arguments.keys() - required - optional:
        raise ValueError('Incorrect operation fields')
    normalized = dict(arguments)
    for key in ('path', 'destination'):
        if key in normalized:
            normalized[key] = path(normalized[key])
            if operation in _WRITES and len(normalized[key]) == 3:
                raise ValueError('Cannot modify a drive root')
    if 'expected_sha256' in normalized:
        expected = normalized['expected_sha256']
        if not isinstance(expected, str) or not (
                HASH.fullmatch(expected) or expected == 'missing' and operation == 'file_write'):
            raise ValueError('Expected SHA256 required; missing only permits new file creation')
    if operation == 'file_write':
        if not isinstance(normalized['content_base64'], str):
            raise ValueError('Base64 content required')
        content = base64.b64decode(normalized['content_base64'], validate=True)
        if len(content) > MAX_FILE:
            raise ValueError('Write/transfer limit is 64 KiB per file')
    for key, default, low, high in (
            ('offset', 0, 0, 2**40), ('length', 4096, 1, 4096),
            ('timeout_seconds', 30, 1, 120)):
        if key in normalized or key in optional:
            value = normalized.get(key, default)
            if type(value) is not int or not low <= value <= high:
                raise ValueError('Invalid ' + key)
            normalized[key] = value
    if operation == 'powershell':
        script = normalized['script']
        if not isinstance(script, str) or not 1 <= len(script) <= 8000 or '\x00' in script:
            raise ValueError('PowerShell script must contain 1..8000 characters')
    if operation in {'program_close', 'program_kill'}:
        if type(normalized['pid']) is not int or normalized['pid'] <= 4:
            raise ValueError('Use one observed process PID')
        start = normalized['start_time']
        if not isinstance(start, str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT[0-9:.]+Z', start):
            raise ValueError('Observed process start_time required to prevent PID reuse')
    if operation == 'service_control':
        if not isinstance(normalized['name'], str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', normalized['name']):
            raise ValueError('Exact service name required')
        if normalized['action'] not in ('start', 'stop', 'restart'):
            raise ValueError('Invalid service action')
    return normalized
