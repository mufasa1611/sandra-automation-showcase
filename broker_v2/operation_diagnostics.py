"""Public diagnostic metadata from the original operation's journal transition."""
import json
import re

from endpoint_protocol.contract import RECEIPT_KEYS


_ENDPOINT_CODES = frozenset({
    'not_found', 'unknown_or_missing_field', 'invalid_frame', 'unsupported_frame',
    'invalid_json', 'invalid_digest', 'spec_hash_mismatch', 'identity_mismatch',
    'original_request_binding_mismatch', 'computer_use_disabled', 'native_read_busy',
    'computer_post_capture', 'computer_capture_target', 'computer_action_unsupported',
    'computer_input_coordinates', 'computer_input_button', 'computer_input_shortcut',
    'computer_input_text', 'unsupported_operation_or_args', 'invalid_original_request',
    'invalid_original_request_sha256', 'frame_too_large',
})


def receipt_shape(frame):
    """Record expected field names and counts, never raw peer payloads."""
    if type(frame) is not dict:
        return {'frame_kind': 'non_object', 'missing': sorted(RECEIPT_KEYS), 'extra_count': 0}
    kind = frame.get('kind')
    result = {
        'frame_kind': kind if kind in ('error', 'receipt') else 'other',
        'missing': sorted(RECEIPT_KEYS.difference(frame)),
        'extra_count': len(frame.keys() - RECEIPT_KEYS),
    }
    code = frame.get('code')
    if kind == 'error' and isinstance(code, str) and code in _ENDPOINT_CODES:
        result['endpoint_code'] = code
    return result


def unknown_diagnostic(connection, operation_id):
    row = connection.execute(
        "SELECT seq, old, evidence FROM v2_transitions WHERE operation_id=? AND new='UNKNOWN' "
        "ORDER BY seq DESC LIMIT 1", (operation_id,)).fetchone()
    diagnostic = {'record': 'v2_transitions', 'reason': 'reason_not_recorded'}
    if row is None:
        return diagnostic
    diagnostic.update(sequence=row[0], previous_state=row[1])
    try:
        evidence = json.loads(row[2])
    except (TypeError, ValueError, RecursionError):
        return diagnostic
    if not isinstance(evidence, dict):
        return diagnostic
    for key in ('source', 'reason', 'error_type', 'native_error'):
        value = evidence.get(key)
        if isinstance(value, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,159}', value):
            diagnostic[key] = value
    descriptions = {
        'receipt_fields': 'حقول الرد الوارد لا تطابق صيغة إيصال التنفيذ المطلوبة.',
        'connection_timeout': 'انتهت مهلة الاتصال قبل تأكيد نتيجة التنفيذ.',
        'endpoint_delivery_unknown': 'تعذر الحصول على تأكيد تسليم الأمر أو نتيجة تنفيذه من الجهاز.',
        'worker_disconnected': 'انقطع الاتصال بمنفّذ الأمر قبل تأكيد النتيجة.',
        'verification_required': 'الأدلة المتاحة لا تكفي لتأكيد النتيجة.',
    }
    if diagnostic['reason'] in descriptions:
        diagnostic['reason_ar'] = descriptions[diagnostic['reason']]
    shape = evidence.get('receipt_shape')
    if diagnostic['reason'] == 'receipt_fields' and isinstance(shape, dict):
        kind, missing, extra = shape.get('frame_kind'), shape.get('missing'), shape.get('extra_count')
        if (kind in ('error', 'receipt', 'other', 'non_object') and isinstance(missing, list)
                and len(missing) <= len(RECEIPT_KEYS) and type(extra) is int and extra >= 0
                and all(isinstance(k, str) and k in RECEIPT_KEYS for k in missing)):
            detail = {'frame_kind': kind, 'missing': missing, 'extra_count': extra}
            code = shape.get('endpoint_code')
            if kind == 'error' and isinstance(code, str) and code in _ENDPOINT_CODES:
                detail['endpoint_code'] = code
            diagnostic['receipt_shape'] = detail
    return diagnostic
