"""Bounded text/reply operations for the enrolled V2 Windows worker.

These arguments convey intent, never authority or a claim that a user read a
message. The immutable outer V2 envelope supplies identity and the request ID;
for a send that same ID is the message ID used for all subsequent observations.
"""
import json
import re


MESSAGE_OPERATIONS = frozenset({
    'message_send', 'message_status', 'message_close', 'message_capabilities',
})
_ID = re.compile(r'[a-f0-9]{32}\Z', re.ASCII)
_FILE = re.compile(r'https://notifications\.example\.invalid/file/[A-Za-z0-9]{12}(?:\.[A-Za-z0-9]{1,12})?\Z', re.ASCII)
_HASH = re.compile(r'[a-f0-9]{64}\Z', re.ASCII)
LOCALES = frozenset({'ar', 'de', 'en'})


def text_value(value, maximum=2000, *, multiline=True, empty=False):
    """Validate Unicode scalars and the corresponding native UTF-16 budget."""
    if (type(value) is not str or not (0 if empty else 1) <= len(value) <= maximum
            or any(ord(c) < 32 and (not multiline or c not in '\t\r\n')
                   or 0x7f <= ord(c) <= 0x9f for c in value)):
        raise ValueError('Bounded plain Unicode text required')
    try:
        encoded = value.encode('utf-16-le')
    except UnicodeEncodeError as error:
        raise ValueError('Unicode scalars required') from error
    if len(encoded) // 2 > maximum * 2:
        raise ValueError('Native text limit exceeded')
    return value


def _filename(value):
    text_value(value, 120, multiline=False)
    if (value != value.strip() or value in {'.', '..', '.sandra-partial'}
            or any(c in value for c in '/\\:*?"<>|') or value.endswith(('.', ' '))):
        raise ValueError('Bounded attachment filename required')
    return value


def validate_reply_attachment(value):
    if (type(value) is not dict or set(value) != {'name', 'size', 'sha256'}
            or type(value.get('size')) is not int or not 1 <= value['size'] <= 100000000
            or type(value.get('sha256')) is not str or not _HASH.fullmatch(value['sha256'])):
        raise ValueError('Exact saved attachment metadata required')
    _filename(value['name'])
    return dict(value)


def validate_attachment(value):
    if (type(value) is not dict or not {'name', 'size', 'url'} <= set(value)
            or set(value) - {'name', 'size', 'url', 'sha256'}
            or type(value.get('size')) is not int or not 1 <= value['size'] <= 100000000
            or type(value.get('url')) is not str or not _FILE.fullmatch(value['url'])):
        raise ValueError('Attachment must be an existing ntfy file reference')
    _filename(value['name'])
    if 'sha256' in value and (type(value['sha256']) is not str or not _HASH.fullmatch(value['sha256'])):
        raise ValueError('Attachment SHA256 required')
    return dict(value)


def validate_presentation(value, *, require_translation=True):
    allowed = {'recipient', 'original_language', 'target_language', 'translated_text',
               'bilingual', 'translate_reply', 'wake_if_offline'}
    if type(value) is not dict or set(value) - allowed:
        raise ValueError('Exact message presentation fields required')
    result = {'recipient': '', 'original_language': 'en', 'target_language': 'en',
              'translated_text': '', 'bilingual': False, 'translate_reply': False,
              'wake_if_offline': False, **value}
    text_value(result['recipient'], 80, multiline=False, empty=True)
    for key in ('original_language', 'target_language'):
        if type(result[key]) is not str or result[key] not in LOCALES:
            raise ValueError('Supported message language required')
    text_value(result['translated_text'], 4096, empty=True)
    for key in ('bilingual', 'translate_reply', 'wake_if_offline'):
        if type(result[key]) is not bool:
            raise ValueError('Explicit presentation boolean required')
    if require_translation and result['target_language'] != result['original_language'] and not result['translated_text']:
        raise ValueError('Provide translated text before display')
    return result


def validate_message_arguments(operation, arguments):
    if type(operation) is not str or operation not in MESSAGE_OPERATIONS:
        raise ValueError('Unknown message operation')
    if type(arguments) is not dict:
        raise ValueError('Exact message argument fields required')
    if operation == 'message_send':
        if (not {'text', 'alarm_until_reply'} <= set(arguments)
                or set(arguments) - {'text', 'alarm_until_reply', 'presentation', 'attachment'}):
            raise ValueError('Exact send fields required')
        text_value(arguments['text'])
        if type(arguments['alarm_until_reply']) is not bool:
            raise ValueError('Explicit message alert boolean required')
        if 'presentation' in arguments:
            validate_presentation(arguments['presentation'])
        if 'attachment' in arguments:
            validate_attachment(arguments['attachment'])
    elif operation in {'message_status', 'message_close'}:
        if (set(arguments) != {'message_id'} or type(arguments['message_id']) is not str
                or _ID.fullmatch(arguments['message_id']) is None):
            raise ValueError('Original message ID required')
    elif arguments:
        raise ValueError('Message capabilities takes no arguments')
    return json.loads(json.dumps(arguments, ensure_ascii=True, allow_nan=False))
