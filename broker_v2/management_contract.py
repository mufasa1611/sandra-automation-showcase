"""Pure arguments for the existing PC management family; never a dispatcher.

The frozen desktop and internal draft contracts retain their own namespaces.
Approval, credentials, device binding and risk attestation come from the host,
never an argument object. Programs and PowerShell are not sandboxes.
"""
import json
import ntpath
import re

from .operation_validation import OPERATIONS as FROZEN_OPERATIONS, path, validate


MANAGEMENT_VERSION = '2.2-management1'
POWER_OPERATIONS = frozenset({'wake', 'shutdown', 'restart', 'sleep'})
MANAGEMENT_OPERATIONS = frozenset({
    'system', 'file_list', 'file_stat', 'file_read', 'file_write', 'file_mkdir',
    'file_copy', 'file_move', 'file_delete', 'process_list', 'service_list',
    'program_start', 'program_close', 'program_kill', 'service_control',
    'powershell', 'resources', 'find_processes', 'power_status',
})
PC_OPERATIONS = MANAGEMENT_OPERATIONS | POWER_OPERATIONS
READ_OPERATIONS = frozenset({
    'system', 'file_list', 'file_stat', 'file_read', 'process_list',
    'service_list', 'resources', 'find_processes', 'power_status',
})


def _schema(properties, required=()):
    return {'type': 'object', 'properties': properties, 'required': list(required),
            'additionalProperties': False}


PATH = {'type': 'string', 'minLength': 3, 'maxLength': 512,
        'pattern': r'^[A-Za-z]:[\\/]'}
HASH = {'type': 'string', 'pattern': '^[a-f0-9]{64}$', 'minLength': 64, 'maxLength': 64}
QUERY = {'type': 'string', 'maxLength': 80, 'pattern': r'^[^\x00-\x1f]*$'}
PC_ARGUMENT_SCHEMAS = {
    **{name: _schema({}) for name in POWER_OPERATIONS | {'system', 'resources', 'power_status'}},
    'file_list': _schema({'path': PATH, 'offset': {'type': 'integer', 'minimum': 0, 'maximum': 2**40},
                          'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100}}, ['path']),
    'file_stat': _schema({'path': PATH}, ['path']),
    'file_read': _schema({'path': PATH, 'offset': {'type': 'integer', 'minimum': 0, 'maximum': 2**40},
                          'length': {'type': 'integer', 'minimum': 1, 'maximum': 4096},
                          'expected_sha256': HASH}, ['path']),
    'file_write': _schema({'path': PATH, 'content_base64': {'type': 'string', 'maxLength': 87384},
                           'expected_sha256': {'type': 'string', 'pattern': '^(missing|[a-f0-9]{64})$'},
                           'existing_backup_path': PATH},
                          ['path', 'content_base64', 'expected_sha256']),
    'file_mkdir': _schema({'path': PATH}, ['path']),
    **{name: _schema({'path': PATH, 'destination': PATH, 'expected_sha256': HASH},
                    ['path', 'destination', 'expected_sha256']) for name in ('file_copy', 'file_move')},
    'file_delete': _schema({'path': PATH, 'expected_sha256': HASH}, ['path', 'expected_sha256']),
    **{name: _schema({'query': QUERY}) for name in ('process_list', 'service_list', 'find_processes')},
    'program_start': _schema({'path': PATH, 'expected_sha256': HASH,
                             'arguments': {'type': 'array', 'maxItems': 32,
                                           'items': {'type': 'string', 'maxLength': 1024}}},
                            ['path', 'expected_sha256']),
    **{name: _schema({'pid': {'type': 'integer', 'minimum': 5},
                     'start_time': {'type': 'string', 'pattern': r'^\d{4}-\d\d-\d\dT[0-9:.]+Z$'}},
                    ['pid', 'start_time']) for name in ('program_close', 'program_kill')},
    'service_control': _schema({'name': {'type': 'string', 'pattern': '^[A-Za-z0-9_.-]{1,128}$'},
                                'action': {'enum': ['start', 'stop', 'restart']}}, ['name', 'action']),
    'powershell': _schema({'script': {'type': 'string', 'minLength': 1, 'maxLength': 8000},
                           'timeout_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 120},
                           'stdin': {'type': 'string', 'maxLength': 4096,
                                     'description': 'Resident-only Console.In text, at most 4096 UTF-8 bytes; no open interactive input.'}}, ['script']),
}


def _canonical_path(value):
    # The same resource identity guard as contract.windows_path, without a
    # reverse import into the envelope module that imports this pure module.
    if (type(value) is not str or not re.match(r'^[A-Za-z]:[\\/]', value)
            or len(value) > 512 or any(ord(char) < 32 for char in value)
            or any(char in value[2:] for char in ':*?"<>|')):
        raise ValueError('Absolute unambiguous local Windows path required')
    for part in re.split(r'[\\/]', value[3:]):
        if (part in ('.', '..') or part.endswith((' ', '.')) or re.search(r'~[0-9]', part)
                or re.fullmatch(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',
                                part.split('.')[0], re.I)):
            raise ValueError('Reserved device name or path alias refused')
    return ntpath.normcase(ntpath.normpath(value))


def validate_pc_arguments(operation, arguments):
    """Return detached normalized intent with the existing bounded limits."""
    if type(operation) is not str or operation not in PC_OPERATIONS or type(arguments) is not dict:
        raise ValueError('Known PC operation and exact argument object required')
    spec = PC_ARGUMENT_SCHEMAS[operation]
    if not set(spec['required']) <= set(arguments) or set(arguments) - set(spec['properties']):
        raise ValueError('Exact PC argument fields required')
    if operation in FROZEN_OPERATIONS:
        # W26 extends only this management contract. The older frozen draft
        # validator is unchanged and cannot silently accept a new recovery key.
        old_arguments = ({k:v for k,v in arguments.items() if k != 'existing_backup_path'}
                         if operation == 'file_write' else
                         {k:v for k,v in arguments.items() if k != 'stdin'}
                         if operation == 'powershell' else arguments)
        normalized = validate(operation, old_arguments)
        if operation == 'powershell' and 'stdin' in arguments:
            value = arguments['stdin']
            if type(value) is not str or len(value.encode('utf-8', errors='strict')) > 4096:
                raise ValueError('Bounded UTF-8 PowerShell stdin required')
            normalized['stdin'] = value
        if operation == 'file_write' and 'existing_backup_path' in arguments:
            if normalized['expected_sha256'] == 'missing':
                raise ValueError('Existing backup only applies to conditional replacement')
            normalized['existing_backup_path'] = path(arguments['existing_backup_path'])
            if len(normalized['existing_backup_path']) == 3:
                raise ValueError('Existing backup must name one file')
    else:
        normalized = dict(arguments)
        if 'path' in normalized:
            normalized['path'] = path(normalized['path'])
            if operation == 'program_start' and (len(normalized['path']) == 3
                                                  or not normalized['path'].lower().endswith('.exe')):
                raise ValueError('Exact executable path required')
        if operation == 'file_list':
            for key, default, low, high in (('offset', 0, 0, 2**40), ('limit', 50, 1, 100)):
                value = normalized.get(key, default)
                if type(value) is not int or not low <= value <= high:
                    raise ValueError('Bounded exact directory page required')
                normalized[key] = value
        if operation in {'process_list', 'service_list', 'find_processes'}:
            query = normalized.get('query', '')
            if type(query) is not str or len(query) > 80 or any(ord(c) < 32 for c in query):
                raise ValueError('Bounded process/service query required')
            normalized['query'] = query
        if operation == 'program_start':
            if type(normalized['expected_sha256']) is not str or not re.fullmatch('[a-f0-9]{64}', normalized['expected_sha256']):
                raise ValueError('Exact executable hash required')
            argv = normalized.get('arguments', [])
            if (type(argv) is not list or len(argv) > 32
                    or any(type(value) is not str or len(value) > 1024 or '\0' in value for value in argv)):
                raise ValueError('Bounded executable arguments required')
            normalized['arguments'] = argv
    for field in ('path', 'destination', 'existing_backup_path'):
        if field in normalized:
            normalized[field] = _canonical_path(normalized[field])
    if ('existing_backup_path' in normalized
            and normalized['existing_backup_path'] == normalized['path']):
        raise ValueError('Existing backup must be a distinct file')
    return json.loads(json.dumps(normalized, ensure_ascii=True, allow_nan=False))


def minimum_sensitive(operation, arguments):
    """A floor, never a classifier that declares arbitrary work routine."""
    if operation not in PC_OPERATIONS:
        raise ValueError('Known PC operation required')
    return (operation in {'powershell', 'file_delete', 'program_kill', 'service_control',
                          'shutdown', 'restart', 'sleep'}
            or operation == 'file_write' and arguments.get('expected_sha256') != 'missing')

