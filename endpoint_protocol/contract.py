"""Strict, bounded endpoint wire contract shared with C#.

Canonicalization is UTF-8 JSON, recursively ordinal-sorted ASCII object keys,
minimal escaping, no insignificant whitespace, integers within IEEE754 exact
range only. Canonicalization never normalizes Unicode or request content.
"""
import base64
import binascii
from datetime import datetime
import hashlib
import json
import re

MAX_FRAME_BYTES = 65536
MAX_COMPUTER_IMAGE_FRAME_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 16
SAFE_INTEGER = 9007199254740991
COMMAND_KEYS = frozenset(("v", "kind", "request_id", "operation_id", "owner_id", "client_id",
    "device_id", "boot_id", "epoch", "session_sid", "session_id", "provider_generation",
    "operation", "args", "spec_hash", "original_request", "original_request_sha256"))
RECEIPT_KEYS = frozenset(("v", "kind", "request_id", "spec_hash", "state", "sequence", "result", "error"))
IDENTITY_KEYS = ("owner_id", "device_id", "boot_id", "session_sid", "session_id", "provider_generation")
STATES = frozenset(("ACCEPTED", "STARTED", "FINISHED", "CANCELLED", "UNKNOWN"))
IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
FILE_OPERATIONS = {"file.list": "file_list", "file.stat": "file_stat", "file.read": "file_read",
                   "file.write": "file_write", "file.move": "file_move", "file.delete": "file_delete"}
MUTATION_OPERATIONS = frozenset(("file.write", "file.move", "file.delete"))
SYSTEM_OPERATIONS = {"process.list": "process_list", "service.list": "service_list",
                     "program.kill": "program_kill", "service.control": "service_control"}
POWERSHELL_OPERATIONS = {"powershell.run": "powershell"}
# Typed power operations are bound to the same frozen request/receipt as every
# other G2 command. Wake-on-LAN stays a separate offline management operation.
POWER_WIRE_OPERATIONS = {"power.status": "power_status", "power.restart": "restart"}
MESSAGE_WIRE_OPERATIONS = {"message.show": "message_send", "message.status": "message_status",
                           "message.close": "message_close", "message.capabilities": "message_capabilities"}
MESSAGE_NONCE = re.compile(r"[a-f0-9]{32}\Z", re.ASCII)
COMPUTER_OPERATIONS = {
    "computer.session.start": "visual_start", "computer.windows": "visual_windows",
    "computer.session.status": "visual_status", "computer.session.stop": "visual_stop",
    "computer.capture": "visual_capture", "computer.input": "visual_input",
    "computer.session.canary": "visual_start",
    "computer.session.capture": "visual_start",
}
COMPUTER_SESSION = re.compile(r"[a-f0-9]{32}\Z", re.ASCII)
COMPUTER_MONITOR = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z", re.ASCII)
COMPUTER_NATIVE_ID = re.compile(r"[1-9][0-9]{0,18}\Z", re.ASCII)
COMPUTER_IMAGE_MAX_BYTES = 10 * 1024 * 1024
COMPUTER_IMAGE_LEGACY_CHUNK_BYTES = 24576
COMPUTER_IMAGE_CHUNK_BYTES = 1024 * 1024
# Kept at this independent wire boundary: endpoint_protocol is deployed without
# broker_v2. Match the existing public action policy and C# endpoint exactly.
COMPUTER_SHORTCUTS = frozenset({
    "CTRL+A", "CTRL+C", "CTRL+V", "CTRL+X", "CTRL+Z", "CTRL+Y", "CTRL+F", "CTRL+S", "CTRL+O", "CTRL+N", "CTRL+TAB",
    "CTRL+SHIFT+TAB", "ALT+TAB", "ALT+F4", "ESC", "ENTER", "TAB", "SHIFT+TAB", "F2", "F5", "HOME", "END", "BACKSPACE",
    "DELETE", "PAGEUP", "PAGEDOWN", "UP", "DOWN", "LEFT", "RIGHT", "CTRL+SHIFT+S", "CTRL+P", "CTRL+W", "CTRL+L", "CTRL+T", "CTRL+SHIFT+T",
    "CTRL+HOME", "CTRL+END", "CTRL+LEFT", "CTRL+RIGHT", "SHIFT+HOME", "SHIFT+END", "SHIFT+LEFT", "SHIFT+RIGHT", "SHIFT+UP", "SHIFT+DOWN",
    "CTRL+SHIFT+HOME", "CTRL+SHIFT+END", "CTRL+SHIFT+LEFT", "CTRL+SHIFT+RIGHT", "ALT+LEFT", "ALT+RIGHT", "ALT+SPACE",
})
# Canonical Native key names in the order established by the public normalizer.
WINDOWS_SHORTCUT = re.compile(r"(?:CTRL\+)?(?:ALT\+)?(?:SHIFT\+)?WIN\+(?:[A-Z0-9]|F(?:[1-9]|1[0-2])|ENTER|TAB|ESC|BACKSPACE|DELETE|SPACE|HOME|END|LEFT|UP|RIGHT|DOWN|PAGEUP|PAGEDOWN)", re.ASCII)


def is_windows_shortcut(value):
    return type(value) is str and WINDOWS_SHORTCUT.fullmatch(value) is not None


COMPUTER_BATCH_SHORTCUTS = frozenset({
    "CTRL+A", "CTRL+C", "CTRL+V", "CTRL+X", "CTRL+Z", "CTRL+Y",
    "TAB", "SHIFT+TAB", "HOME", "END", "BACKSPACE", "DELETE",
    "UP", "DOWN", "LEFT", "RIGHT", "CTRL+HOME", "CTRL+END",
    "CTRL+LEFT", "CTRL+RIGHT", "SHIFT+HOME", "SHIFT+END",
    "SHIFT+LEFT", "SHIFT+RIGHT", "SHIFT+UP", "SHIFT+DOWN",
    "CTRL+SHIFT+HOME", "CTRL+SHIFT+END", "CTRL+SHIFT+LEFT", "CTRL+SHIFT+RIGHT",
    "ENTER", "ESC",
})
COMPUTER_BATCH_ID = re.compile(r"[A-Za-z0-9_-]{1,32}\Z", re.ASCII)

CREATION_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z\Z", re.ASCII)
MAX_WRITE_BYTES = 4096
MAX_FILE_OFFSET = 2**40


class ProtocolError(ValueError):
    def __init__(self, code, detail=None):
        self.code = code
        super().__init__(detail or code)


def _walk(value, depth=1):
    if depth > MAX_DEPTH:
        raise ProtocolError("depth_limit")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if abs(value) > SAFE_INTEGER:
            raise ProtocolError("integer_range")
        return
    if type(value) is str:
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ProtocolError("invalid_unicode") from exc
        return
    if type(value) is list:
        for item in value:
            _walk(item, depth + 1)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str or not key.isascii():
                raise ProtocolError("invalid_key")
            _walk(key, depth + 1)
            _walk(item, depth + 1)
        return
    raise ProtocolError("unsupported_type")


def canonical_bytes(value):
    _walk(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate_key")
        result[key] = value
    return result


def decode_frame(raw, *, image_response=False):
    if type(raw) is not bytes:
        raise ProtocolError("frame_bytes_required")
    if type(image_response) is not bool:
        raise ProtocolError("invalid_image_response_mode")
    maximum = MAX_COMPUTER_IMAGE_FRAME_BYTES if image_response else MAX_FRAME_BYTES
    if len(raw) > maximum:
        raise ProtocolError("frame_too_large")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                           parse_float=lambda _: (_ for _ in ()).throw(ProtocolError("integer_required")),
                           parse_constant=lambda _: (_ for _ in ()).throw(ProtocolError("integer_required")))
    except ProtocolError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("malformed_json") from exc
    _walk(value)
    if type(value) is not dict:
        raise ProtocolError("object_required")
    if len(raw) > MAX_FRAME_BYTES:
        _large_image_response(value)
    return value


def encode_frame(value, *, image_response=False):
    raw = canonical_bytes(value)
    if type(image_response) is not bool:
        raise ProtocolError("invalid_image_response_mode")
    maximum = MAX_COMPUTER_IMAGE_FRAME_BYTES if image_response else MAX_FRAME_BYTES
    if len(raw) > maximum:
        raise ProtocolError("frame_too_large")
    if len(raw) > MAX_FRAME_BYTES:
        _large_image_response(value)
    return raw


def _large_image_response(value):
    # The transport opt-in never widens command, receipt, sync or error frames.
    if type(value) is not dict or value.get("kind") != "computer_image_query_result":
        raise ProtocolError("frame_too_large")
    validate_frame(value)


def _identifier(value):
    if type(value) is not str or not IDENTIFIER.fullmatch(value):
        raise ProtocolError("invalid_identifier")


def _integer(value, minimum=0):
    if type(value) is not int or not minimum <= value <= SAFE_INTEGER:
        raise ProtocolError("invalid_integer")


def spec_hash(command):
    return hashlib.sha256(canonical_bytes({k: v for k, v in command.items() if k != "spec_hash"})).hexdigest()


def _read_path(value):
    # Broker freezes normalized local-drive paths. Do not normalize signed wire
    # content here; physical path/handle containment is the native reader's job.
    if (type(value) is not str or not 3 <= len(value) <= 512
            or re.match(r"^[A-Za-z]:\\", value, re.ASCII) is None
            or any(ord(c) < 32 or c in '/:*?"<>|' for c in value[2:])):
        raise ProtocolError("invalid_read_path")
    if len(value) == 3:
        return
    for part in value[3:].split("\\"):
        name = part.split(".", 1)[0].translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"))
        if (part in ("", ".", "..") or part.endswith((" ", "."))
                or re.search(r"~[0-9]", part, re.ASCII)
                or name in {"con", "prn", "aux", "nul", "conin$", "conout$"}
                or re.fullmatch(r"(?:com|lpt)[1-9¹²³]", name, re.ASCII)):
            raise ProtocolError("invalid_read_path")


def validate_read_args(operation, args):
    """Validate frozen bounded arguments without defaults, normalization or IO."""
    if type(operation) is not str or type(args) is not dict:
        raise ProtocolError("unsupported_operation_or_args")
    _walk(args)
    if operation == "system.read":
        if args:
            raise ProtocolError("unsupported_operation_or_args")
        return args
    required = {"file.list": {"path", "offset", "limit"}, "file.stat": {"path"},
                "file.read": {"path", "offset", "length"}}.get(operation)
    optional = {"expected_sha256"} if operation == "file.read" else set()
    if required is None or not required <= args.keys() or args.keys() - required - optional:
        raise ProtocolError("unsupported_operation_or_args")
    _read_path(args["path"])
    for field, minimum, maximum in (("offset", 0, MAX_FILE_OFFSET), ("limit", 1, 100), ("length", 1, 4096)):
        if field in args and (type(args[field]) is not int or not minimum <= args[field] <= maximum):
            raise ProtocolError("invalid_read_bounds")
    if "expected_sha256" in args and (type(args["expected_sha256"]) is not str or not DIGEST.fullmatch(args["expected_sha256"])):
        raise ProtocolError("invalid_digest")
    return args


def validate_mutation_args(operation, args):
    """Exact, bounded file effects; authority and physical handles stay outside."""
    required = {"file.write": {"path", "content_base64", "expected_sha256"},
                "file.move": {"path", "destination", "expected_sha256"},
                "file.delete": {"path", "expected_sha256"}}.get(operation)
    optional = {'existing_backup_path'} if operation == 'file.write' else set()
    if (required is None or type(args) is not dict or not required <= args.keys()
            or args.keys() - required - optional):
        raise ProtocolError("unsupported_operation_or_args")
    _walk(args)
    for field in ("path", "destination", "existing_backup_path"):
        if field in args:
            _read_path(args[field])
            if len(args[field]) == 3:
                raise ProtocolError("invalid_mutation_path")
    expected = args["expected_sha256"]
    if (type(expected) is not str or not (DIGEST.fullmatch(expected)
            or operation == "file.write" and expected == "missing")):
        raise ProtocolError("invalid_digest")
    if operation == "file.write":
        if 'existing_backup_path' in args and (expected == 'missing'
                or args['existing_backup_path'].casefold() == args['path'].casefold()):
            raise ProtocolError('invalid_existing_backup')
        encoded = args["content_base64"]
        if type(encoded) is not str or len(encoded) > 5464:
            raise ProtocolError("invalid_write_content")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error):
            raise ProtocolError("invalid_write_content") from None
        if len(raw) > MAX_WRITE_BYTES or base64.b64encode(raw).decode("ascii") != encoded:
            raise ProtocolError("invalid_write_content")
    if operation == "file.move" and args["path"].casefold() == args["destination"].casefold():
        raise ProtocolError("invalid_mutation_path")
    return args


def validate_creation_time(value):
    """Keep the exact 100ns UTC identity as text, never a JSON/float timestamp."""
    if type(value) is not str or CREATION_TIME.fullmatch(value) is None:
        raise ProtocolError("invalid_process_identity")
    try:
        datetime.fromisoformat(value)
    except ValueError:
        raise ProtocolError("invalid_process_identity") from None
    return value


def validate_system_args(operation, args):
    """The existing process/service intent, bounded before durable acceptance."""
    required = {"process.list": {"query"}, "service.list": {"query"},
                "program.kill": {"pid", "start_time"},
                "service.control": {"name", "action"}}.get(operation)
    if required is None or type(args) is not dict or set(args) != required:
        raise ProtocolError("unsupported_operation_or_args")
    _walk(args)
    if operation in {"process.list", "service.list"}:
        query = args["query"]
        if type(query) is not str or len(query) > 80 or any(ord(c) < 32 for c in query):
            raise ProtocolError("invalid_system_query")
    elif operation == "program.kill":
        if type(args["pid"]) is not int or not 5 <= args["pid"] <= 2147483647:
            raise ProtocolError("invalid_process_identity")
        validate_creation_time(args["start_time"])
    else:
        if (type(args["name"]) is not str
                or re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", args["name"], re.ASCII) is None
                or type(args["action"]) is not str or args["action"] not in {"start", "stop", "restart"}):
            raise ProtocolError("invalid_service_control")
    return args


def validate_power_args(operation, args):
    if operation not in POWER_WIRE_OPERATIONS or type(args) is not dict or args:
        raise ProtocolError("unsupported_operation_or_args")
    return args


def validate_powershell_args(args):
    """Authorized arbitrary code, bounded input; this is not a sandbox."""
    if (type(args) is not dict or not {'script', 'timeout_seconds'} <= args.keys()
            or args.keys() - {'script', 'timeout_seconds', 'stdin'}):
        raise ProtocolError('unsupported_operation_or_args')
    _walk(args)
    script, timeout, stdin = args['script'], args['timeout_seconds'], args.get('stdin', '')
    if type(script) is not str or not 1 <= len(script) <= 8000 or '\0' in script:
        raise ProtocolError('invalid_powershell_script')
    if type(timeout) is not int or not 1 <= timeout <= 120:
        raise ProtocolError('invalid_powershell_timeout')
    if type(stdin) is not str or len(stdin.encode('utf-8')) > 4096:
        raise ProtocolError('invalid_powershell_stdin')
    return args


def validate_message_wire_args(operation, args):
    """Bound native MessageHost envelope; no remote path, process or raw code."""
    if operation not in MESSAGE_WIRE_OPERATIONS or type(args) is not dict:
        raise ProtocolError("unsupported_operation_or_args")
    required = {"nonce", "host_sha256"}
    if "console_worker_seed" in args:
        required.add("console_worker_seed")
        if (type(args["console_worker_seed"]) is not str
                or MESSAGE_NONCE.fullmatch(args["console_worker_seed"]) is None):
            raise ProtocolError("message_console_worker_seed")
        if operation != "message.capabilities":
            required.add("console_user_sid")
            sid = args.get("console_user_sid")
            if (type(sid) is not str or re.fullmatch(r"S-1-(?:[0-9]{1,10}-){1,14}[0-9]{1,10}", sid) is None
                    or sid in {"S-1-5-18", "S-1-5-19", "S-1-5-20"}):
                raise ProtocolError("message_console_user_sid")
    if operation != "message.capabilities":
        required |= {"message_id", "spec_sha256"}
    if operation == "message.show":
        required |= {"text", "alarm_until_reply", "presentation"}
        if "attachment" in args:
            required.add("attachment")
    if set(args) != required:
        raise ProtocolError("message_wire_fields")
    if type(args["nonce"]) is not str or MESSAGE_NONCE.fullmatch(args["nonce"]) is None:
        raise ProtocolError("message_nonce")
    if type(args["host_sha256"]) is not str or DIGEST.fullmatch(args["host_sha256"]) is None:
        raise ProtocolError("message_host_hash")
    if operation != "message.capabilities":
        if (type(args["message_id"]) is not str or MESSAGE_NONCE.fullmatch(args["message_id"]) is None
                or type(args["spec_sha256"]) is not str or DIGEST.fullmatch(args["spec_sha256"]) is None):
            raise ProtocolError("message_identity_fields")
    if operation == "message.show":
        text = args["text"]
        if (type(text) is not str or not 1 <= len(text) <= 2000
                or any(0xD800 <= ord(char) <= 0xDFFF or ord(char) < 32 and char not in "\r\n\t"
                       or 0x7f <= ord(char) <= 0x9f for char in text)):
            raise ProtocolError("message_text")
        if type(args["alarm_until_reply"]) is not bool:
            raise ProtocolError("message_alarm")
        # Standalone endpoint protocol validation must not depend on broker_v2:
        # the gateway and Windows endpoint ship independently of server code.
        presentation = args["presentation"]
        pfields = {"recipient", "original_language", "target_language", "translated_text",
                   "bilingual", "translate_reply", "wake_if_offline"}
        if type(presentation) is not dict or set(presentation) != pfields:
            raise ProtocolError("message_presentation_noncanonical")
        source, target = presentation["original_language"], presentation["target_language"]
        translated, recipient = presentation["translated_text"], presentation["recipient"]
        if (type(source) is not str or type(target) is not str
                or source not in {"ar", "de", "en"} or target not in {"ar", "de", "en"}
                or type(translated) is not str or len(translated) > 4096
                or type(recipient) is not str or len(recipient) > 80
                or source != target and not translated.strip()
                or any(type(presentation[k]) is not bool
                       for k in ("bilingual", "translate_reply", "wake_if_offline"))):
            raise ProtocolError("message_presentation")
        if "attachment" in args:
            attachment = args["attachment"]
            fields = {"name", "size", "url"}
            if type(attachment) is not dict or not fields <= set(attachment) or set(attachment) - fields - {"sha256"}:
                raise ProtocolError("message_attachment")
            if (type(attachment["name"]) is not str or not 1 <= len(attachment["name"]) <= 120
                    or any(ch in attachment["name"] for ch in r'/\\:*?"<>|')
                    or attachment["name"].strip() != attachment["name"]
                    or type(attachment["size"]) is not int or not 1 <= attachment["size"] <= 100000000
                    or type(attachment["url"]) is not str
                    or re.fullmatch(r"https://notifications\.example\.invalid/file/[A-Za-z0-9]{12}(?:\.[A-Za-z0-9]{1,12})?",attachment["url"],re.ASCII) is None
                    or "sha256" in attachment and (type(attachment["sha256"]) is not str
                        or DIGEST.fullmatch(attachment["sha256"]) is None)):
                raise ProtocolError("message_attachment")
    if len(canonical_bytes(args)) > 24576:
        raise ProtocolError("message_input_limit")
    return args


def _validate_message_original(command):
    original = decode_frame(command["original_request"].encode("utf-8"))
    wire = command["operation"]
    operation = MESSAGE_WIRE_OPERATIONS[wire]
    if (original.get("operation") != operation
            or original.get("version") != "2.1-desktop1"
            or type(original.get("arguments")) is not dict
            or any(original.get(k) != command[k]
                   for k in ("request_id", "owner_id", "client_id", "device_id"))):
        raise ProtocolError("message_original_binding")
    native, frozen = command["args"], original["arguments"]
    if wire == "message.show":
        if native["message_id"] != command["request_id"]:
            raise ProtocolError("message_original_id")
        exact = {"text", "alarm_until_reply", "presentation"} | ({"attachment"} if "attachment" in native else set())
        if set(frozen) != exact or any(canonical_bytes(frozen[k]) != canonical_bytes(native[k]) for k in exact):
            raise ProtocolError("message_original_arguments")
    elif wire in ("message.status", "message.close"):
        if set(frozen) != {"message_id"} or native["message_id"] != frozen["message_id"]:
            raise ProtocolError("message_original_id")
    elif frozen:
        raise ProtocolError("message_original_arguments")


def validate_computer_args(operation, args):
    """Typed Native session operations; never accepts executable paths or SIDs.

    User/SID/backend selection is protected Windows configuration, not wire
    authority. The opaque session reference is separately owner/client-bound
    by the resident session bridge. Host opt-in and session policy separately
    authorize the persistent Native scope; parsing alone grants no effects.
    """
    starts = {"computer.session.start", "computer.session.canary", "computer.session.capture"}
    persistent = operation == "computer.session.start" and type(args) is dict and "monitor_ids" in args
    fields = {"session_id", "mode", "duration_seconds"} if operation in starts else {"session_id"}
    if persistent:
        fields.add("monitor_ids")
    if operation == "computer.capture" and type(args) is dict:
        fields.add("monitor_id")
        if "crop" in args:
            fields.add("crop")
    if operation == "computer.input":
        fields |= {"capture_id", "topology_revision", "action", "arguments", "image_reference"}
        if type(args) is dict and "post_capture" in args:
            fields.add("post_capture")
    if operation == "computer.session.capture" and type(args) is dict:
        fields |= {"monitor_id"}
        window = {"window_id", "window_pid", "window_created_filetime"}
        if window & args.keys():
            fields |= window
    if type(operation) is not str or operation not in COMPUTER_OPERATIONS or type(args) is not dict or set(args) != fields:
        raise ProtocolError("computer_arguments")
    _walk(args)
    if type(args["session_id"]) is not str or COMPUTER_SESSION.fullmatch(args["session_id"]) is None:
        raise ProtocolError("computer_session_reference")
    if operation in starts:
        modes = {"observe_only", "observe_and_control"} if persistent else {"observe_only"}
        if type(args["mode"]) is not str or args["mode"] not in modes:
            raise ProtocolError("computer_mode")
        if (type(args["duration_seconds"]) is not int
                or not (15 <= args["duration_seconds"] <= 300 or persistent and args["duration_seconds"] == 0)):
            raise ProtocolError("computer_duration")
    if persistent:
        _computer_monitors(args["monitor_ids"])
    if operation == "computer.capture":
        if type(args["monitor_id"]) is not str or COMPUTER_MONITOR.fullmatch(args["monitor_id"]) is None:
            raise ProtocolError("computer_capture_target")
        if "crop" in args:
            crop = args["crop"]
            if (type(crop) is not dict or set(crop) != {"x", "y", "width", "height"}
                    or any(type(crop[k]) is not int for k in crop)
                    or not 0 <= crop["x"] < 32768 or not 0 <= crop["y"] < 32768
                    or not 1 <= crop["width"] <= 32768 - crop["x"]
                    or not 1 <= crop["height"] <= 32768 - crop["y"]):
                raise ProtocolError("computer_capture_crop")
    if operation == "computer.input":
        _computer_input(args)
        if "post_capture" in args:
            selection = args['post_capture']
            if type(selection) is not dict or not {'monitor_id'} <= set(selection) <= {'monitor_id', 'crop'}:
                raise ProtocolError('computer_post_capture')
            validate_computer_args('computer.capture', dict(selection, session_id=args['session_id']))
    if operation == "computer.session.capture":
        if type(args["monitor_id"]) is not str or COMPUTER_MONITOR.fullmatch(args["monitor_id"]) is None:
            raise ProtocolError("computer_capture_target")
        if "window_id" in args:
            if type(args["window_pid"]) is not int or not 1 <= args["window_pid"] <= 2147483647:
                raise ProtocolError("computer_capture_target")
            for name in ("window_id", "window_created_filetime"):
                value = args[name]
                if (type(value) is not str or COMPUTER_NATIVE_ID.fullmatch(value) is None
                        or int(value) > 9223372036854775807):
                    raise ProtocolError("computer_capture_target")
    return args


def _computer_monitors(monitors):
    if (type(monitors) is not list or not 1 <= len(monitors) <= 16
            or any(type(item) is not str or COMPUTER_MONITOR.fullmatch(item) is None for item in monitors)
            or len(set(monitors)) != len(monitors)):
        raise ProtocolError("computer_original_monitors")


def _computer_input(args):
    # This small wire subset is intentionally narrower than the legacy desktop
    # action catalog. Unsupported actions cannot reach Native accidentally.
    for key, pattern in (("capture_id", COMPUTER_SESSION), ("topology_revision", DIGEST)):
        if type(args[key]) is not str or pattern.fullmatch(args[key]) is None:
            raise ProtocolError("computer_input_reference")
    fields = {"mouse_move": {"x", "y"}, "mouse_click": {"x", "y", "button", "clicks"},
              "mouse_drag": {"x", "y", "end_x", "end_y"},
              "mouse_scroll": {"x", "y", "scroll_x", "scroll_y"},
              "keyboard_type": {"text"}, "keyboard_shortcut": {"shortcut"}}
    action, value = args["action"], args["arguments"]
    if action == "batch":
        if type(value) is not dict or set(value) != {"steps"}:
            raise ProtocolError("computer_input_batch")
        steps = value["steps"]
        if type(steps) is not list or not 1 <= len(steps) <= 10:
            raise ProtocolError("computer_input_batch")
        identifiers = set()
        for index, step in enumerate(steps):
            if type(step) is not dict or set(step) != {"id", "action", "arguments"}:
                raise ProtocolError("computer_input_batch")
            ident, child_action = step["id"], step["action"]
            if (type(ident) is not str or COMPUTER_BATCH_ID.fullmatch(ident) is None
                    or ident in identifiers):
                raise ProtocolError("computer_input_batch_id")
            identifiers.add(ident)
            if type(child_action) is not str or child_action not in fields:
                raise ProtocolError("computer_input_action")
            # Every child is checked against the same admitted image before
            # this parser returns. No nested groups or partial validation.
            _computer_input(dict(args, action=child_action, arguments=step["arguments"]))
            child_args = step["arguments"]
            if child_action == "keyboard_type" and any(c in child_args["text"] for c in "\n\t"):
                raise ProtocolError("computer_input_batch_text")
            if child_action == "keyboard_shortcut":
                shortcut = child_args["shortcut"]
                if (shortcut not in COMPUTER_BATCH_SHORTCUTS
                        or shortcut in {"ENTER", "ESC"} and index != len(steps) - 1):
                    raise ProtocolError("computer_input_batch_key")
        return
    if (type(action) is not str or action not in fields or type(value) is not dict or set(value) != fields[action]):
        raise ProtocolError("computer_input_action")
    for key in ("x", "y", "end_x", "end_y"):
        if key in value and (type(value[key]) is not int or not 0 <= value[key] < 8192):
            raise ProtocolError("computer_input_point")
    if "button" in value and (type(value["button"]) is not str or value["button"] not in {"left", "right", "middle"}):
        raise ProtocolError("computer_input_button")
    if "clicks" in value and (type(value["clicks"]) is not int or value["clicks"] not in (1, 2)):
        raise ProtocolError("computer_input_button")
    if action == "mouse_scroll" and (any(type(value[k]) is not int or not -1200 <= value[k] <= 1200
                                        for k in ("scroll_x", "scroll_y"))
                                     or value['scroll_x'] == value['scroll_y'] == 0):
        raise ProtocolError("computer_input_scroll")
    if action == "keyboard_type":
        text = value["text"]
        if (type(text) is not str or not 1 <= len(text) <= 400
                or any(ord(c) < 32 and c not in "\n\t" or 0xD800 <= ord(c) <= 0xDFFF for c in text)
                or len(text.encode("utf-16-le")) // 2 > 1000):
            raise ProtocolError("computer_input_text")
    if action == "keyboard_shortcut":
        shortcut = value["shortcut"]
        if type(shortcut) is not str or (shortcut not in COMPUTER_SHORTCUTS and not is_windows_shortcut(shortcut)):
            raise ProtocolError("computer_input_key")
    ref = args["image_reference"]
    if type(ref) is not dict or set(ref) != {"capture_request_id", "capture_spec_hash", "image_width", "image_height", "image_sha256"}:
        raise ProtocolError("computer_input_image")
    for key, pattern in (("capture_request_id", COMPUTER_SESSION), ("capture_spec_hash", DIGEST), ("image_sha256", DIGEST)):
        if type(ref[key]) is not str or pattern.fullmatch(ref[key]) is None:
            raise ProtocolError("computer_input_image")
    if any(type(ref[k]) is not int or not 1 <= ref[k] <= 8192 for k in ("image_width", "image_height")):
        raise ProtocolError("computer_input_image")
    if any(value[key] >= ref["image_width" if key.endswith("x") else "image_height"]
           for key in ("x", "y", "end_x", "end_y") if key in value):
        raise ProtocolError("computer_input_point")


def _validate_computer_original(command):
    original = decode_frame(command["original_request"].encode("utf-8"))
    operation, args = command["operation"], command["args"]
    if (original.get("operation") != COMPUTER_OPERATIONS[operation]
            or type(original.get("arguments")) is not dict
            or any(original.get(k) != command[k] for k in ("request_id", "owner_id", "client_id", "device_id"))):
        raise ProtocolError("computer_original_binding")
    frozen = original["arguments"]
    if operation in {"computer.session.start", "computer.session.canary", "computer.session.capture"}:
        # Session ID is a host-generated nonce, not a new authority claim. The
        # public visual_start intent has no session ID until admission creates
        # it. Its actual authorized mode/duration/monitor scope stays frozen.
        if (set(frozen) not in ({"mode", "monitor_ids", "duration_seconds"},
                              {"mode", "monitor_ids", "duration_seconds", "backend"})
                or "backend" in frozen and frozen["backend"] != "native"
                or frozen.get("mode") != args["mode"]
                or type(frozen.get("duration_seconds")) is not int
                or frozen["duration_seconds"] != args["duration_seconds"]):
            raise ProtocolError("computer_original_arguments")
        monitors = frozen["monitor_ids"]
        _computer_monitors(monitors)
        if "monitor_ids" in args and monitors != args["monitor_ids"]:
            raise ProtocolError("computer_original_monitors")
        if operation == "computer.session.capture" and monitors != [args["monitor_id"]]:
            raise ProtocolError("computer_capture_monitor_binding")
    elif operation in {"computer.capture", "computer.input"}:
        bound = {key: value for key, value in args.items() if key != "image_reference"}
        if canonical_bytes(frozen) != canonical_bytes(bound):
            raise ProtocolError("computer_original_arguments")
    elif set(frozen) != {"session_id"} or canonical_bytes(frozen) != canonical_bytes(args):
        raise ProtocolError("computer_original_arguments")


def validate_operation_args(operation, args):
    if type(operation) is str and operation in COMPUTER_OPERATIONS:
        return validate_computer_args(operation, args)
    if operation in MESSAGE_WIRE_OPERATIONS:
        return validate_message_wire_args(operation, args)
    if operation == 'powershell.run':
        return validate_powershell_args(args)
    if operation in POWER_WIRE_OPERATIONS:
        return validate_power_args(operation, args)
    if type(operation) is str and operation in SYSTEM_OPERATIONS:
        return validate_system_args(operation, args)
    if type(operation) is str and operation in MUTATION_OPERATIONS:
        return validate_mutation_args(operation, args)
    return validate_read_args(operation, args)


def _validate_file_original(command):
    original = decode_frame(command["original_request"].encode("utf-8"))
    operations = {**FILE_OPERATIONS, **SYSTEM_OPERATIONS, **POWERSHELL_OPERATIONS, **POWER_WIRE_OPERATIONS}
    if (original.get("operation") != operations[command["operation"]]
            or type(original.get("arguments")) is not dict
            or canonical_bytes(original["arguments"]) != canonical_bytes(command["args"])
            or any(original.get(key) != command[key] for key in ("request_id", "owner_id", "client_id", "device_id"))):
        raise ProtocolError("original_request_binding_mismatch")


def validate_command(command, expected_identity=None):
    encode_frame(command)
    if type(command) is not dict or set(command) != COMMAND_KEYS:
        raise ProtocolError("command_fields")
    if type(command["v"]) is not int or command["v"] != 1 or command["kind"] != "command":
        raise ProtocolError("unsupported_version_or_kind")
    for key in ("request_id", "operation_id", "owner_id", "client_id", "device_id", "boot_id", "session_sid"):
        _identifier(command[key])
    for key in ("epoch", "provider_generation"):
        _integer(command[key], 1)
    _integer(command["session_id"])
    validate_operation_args(command["operation"], command["args"])
    if type(command["original_request"]) is not str or not command["original_request"]:
        raise ProtocolError("original_request_required")
    if type(command["original_request_sha256"]) is not str or not DIGEST.fullmatch(command["original_request_sha256"]) or hashlib.sha256(command["original_request"].encode("utf-8")).hexdigest() != command["original_request_sha256"]:
        raise ProtocolError("original_request_hash_mismatch")
    if type(command["spec_hash"]) is not str or not DIGEST.fullmatch(command["spec_hash"]) or command["spec_hash"] != spec_hash(command):
        raise ProtocolError("spec_hash_mismatch")
    if command['operation'] == 'powershell.run':
        # Reserve space for FINISHED and the row checksum before any effect.
        # The full frozen original is retained; oversized Unicode is not clipped.
        if (len(command['original_request'].encode('utf-8')) > 49152
                or len(canonical_bytes(command)) > 52000):
            raise ProtocolError('powershell_command_too_large')
    if command["operation"] in COMPUTER_OPERATIONS:
        _validate_computer_original(command)
    elif command["operation"] in MESSAGE_WIRE_OPERATIONS:
        _validate_message_original(command)
    elif (command["operation"] in FILE_OPERATIONS or command["operation"] in SYSTEM_OPERATIONS
          or command['operation'] in POWERSHELL_OPERATIONS or command['operation'] in POWER_WIRE_OPERATIONS):
        _validate_file_original(command)
    if expected_identity is not None:
        if not all(key in expected_identity for key in IDENTITY_KEYS):
            raise ProtocolError("incomplete_identity_binding")
        for key, expected in expected_identity.items():
            if key not in command or type(command[key]) is not type(expected) or command[key] != expected:
                raise ProtocolError("identity_mismatch", key)
    return command


def validate_receipt(receipt):
    if len(encode_frame(receipt)) > MAX_FRAME_BYTES - 1024:
        raise ProtocolError("result_too_large")
    if type(receipt) is not dict or set(receipt) != RECEIPT_KEYS:
        raise ProtocolError("receipt_fields")
    if type(receipt["v"]) is not int or receipt["v"] != 1 or receipt["kind"] != "receipt":
        raise ProtocolError("unsupported_version_or_kind")
    _identifier(receipt["request_id"])
    if type(receipt["spec_hash"]) is not str or not DIGEST.fullmatch(receipt["spec_hash"]):
        raise ProtocolError("invalid_digest")
    _integer(receipt["sequence"], 1)
    if type(receipt["state"]) is not str or receipt["state"] not in STATES:
        raise ProtocolError("invalid_state")
    if receipt["state"] == "FINISHED":
        if type(receipt["result"]) is not dict or receipt["error"] is not None:
            raise ProtocolError("invalid_result")
    elif receipt["result"] is not None:
        raise ProtocolError("unexpected_result")
    if receipt["error"] is not None and type(receipt["error"]) is not str:
        raise ProtocolError("invalid_error")
    return receipt


def validate_frame(frame, expected_identity=None):
    """Validate endpoint frames; transport authenticates the bound peer first."""
    raw = canonical_bytes(frame)
    maximum = (MAX_COMPUTER_IMAGE_FRAME_BYTES if type(frame) is dict
               and frame.get("kind") == "computer_image_query_result" else MAX_FRAME_BYTES)
    if len(raw) > maximum:
        raise ProtocolError("frame_too_large")
    if type(frame) is not dict:
        raise ProtocolError("object_required")
    kind = frame.get("kind")
    if kind == "command":
        return validate_command(frame, expected_identity)
    if kind == "receipt":
        return validate_receipt(frame)
    if type(frame.get("v")) is not int or frame.get("v") != 1:
        raise ProtocolError("unsupported_version_or_kind")
    if kind == "hello":
        if set(frame) != {"v", "kind", "enrollment_epoch", *IDENTITY_KEYS}:
            raise ProtocolError("hello_fields")
        for key in ("owner_id", "device_id", "boot_id", "session_sid"):
            _identifier(frame[key])
        _integer(frame["enrollment_epoch"], 1)
        _integer(frame["provider_generation"], 1)
        _integer(frame["session_id"])
        if expected_identity is not None:
            if not all(key in expected_identity for key in IDENTITY_KEYS):
                raise ProtocolError("incomplete_identity_binding")
            for key in IDENTITY_KEYS:
                if type(frame[key]) is not type(expected_identity[key]) or frame[key] != expected_identity[key]:
                    raise ProtocolError("identity_mismatch", key)
            if "enrollment_epoch" in expected_identity and frame["enrollment_epoch"] != expected_identity["enrollment_epoch"]:
                raise ProtocolError("identity_mismatch", "enrollment_epoch")
    elif kind in ("lookup", "cancel"):
        if set(frame) != {"v", "kind", "request_id", "spec_hash"}:
            raise ProtocolError("control_fields")
        _identifier(frame["request_id"])
        if type(frame["spec_hash"]) is not str or not DIGEST.fullmatch(frame["spec_hash"]):
            raise ProtocolError("invalid_digest")
    elif kind == "message_query":
        if set(frame) != {"v", "kind", "request_id", "spec_hash", "nonce"}:
            raise ProtocolError("message_query_fields")
        _identifier(frame["request_id"])
        if (type(frame["spec_hash"]) is not str or not DIGEST.fullmatch(frame["spec_hash"])
                or type(frame["nonce"]) is not str or not MESSAGE_NONCE.fullmatch(frame["nonce"])):
            raise ProtocolError("message_query_binding")
    elif kind == "message_query_result":
        if set(frame) != {"v", "kind", "request_id", "spec_hash", "nonce", "result"}:
            raise ProtocolError("message_query_result_fields")
        _identifier(frame["request_id"])
        if (type(frame["spec_hash"]) is not str or not DIGEST.fullmatch(frame["spec_hash"])
                or type(frame["nonce"]) is not str or not MESSAGE_NONCE.fullmatch(frame["nonce"])
                or type(frame["result"]) is not dict
                or frame["result"].get("kind") != "resident_message_exchange"):
            raise ProtocolError("message_query_result_binding")
    elif kind == "computer_image_query":
        if set(frame) != {"v", "kind", "request_id", "spec_hash", "nonce", "offset", "length"}:
            raise ProtocolError("computer_image_query_fields")
        _identifier(frame["request_id"])
        if (type(frame["spec_hash"]) is not str or DIGEST.fullmatch(frame["spec_hash"]) is None
                or type(frame["nonce"]) is not str or COMPUTER_SESSION.fullmatch(frame["nonce"]) is None):
            raise ProtocolError("computer_image_query_binding")
        if (type(frame["offset"]) is not int or not 0 <= frame["offset"] < COMPUTER_IMAGE_MAX_BYTES
                or type(frame["length"]) is not int or not 1 <= frame["length"] <= COMPUTER_IMAGE_CHUNK_BYTES):
            raise ProtocolError("computer_image_chunk_bounds")
    elif kind == "computer_image_query_result":
        if set(frame) != {"v", "kind", "request_id", "spec_hash", "nonce", "result"}:
            raise ProtocolError("computer_image_result_fields")
        _identifier(frame["request_id"])
        if (type(frame["spec_hash"]) is not str or DIGEST.fullmatch(frame["spec_hash"]) is None
                or type(frame["nonce"]) is not str or COMPUTER_SESSION.fullmatch(frame["nonce"]) is None):
            raise ProtocolError("computer_image_result_binding")
        result = frame["result"]
        if (type(result) is not dict or set(result) != {
                "capture_id", "sha256", "total_bytes", "offset", "data_base64", "eof", "mime"}
                or type(result["capture_id"]) is not str or COMPUTER_SESSION.fullmatch(result["capture_id"]) is None
                or type(result["sha256"]) is not str or DIGEST.fullmatch(result["sha256"]) is None
                or type(result["total_bytes"]) is not int or not 33 <= result["total_bytes"] <= COMPUTER_IMAGE_MAX_BYTES
                or type(result["offset"]) is not int or not 0 <= result["offset"] < result["total_bytes"]
                or type(result["eof"]) is not bool or result["mime"] != "image/png"
                or type(result["data_base64"]) is not str
                or not 4 <= len(result["data_base64"]) <= 4 * ((COMPUTER_IMAGE_CHUNK_BYTES + 2) // 3)):
            raise ProtocolError("computer_image_result_shape")
        try:
            data = base64.b64decode(result["data_base64"], validate=True)
        except (ValueError, binascii.Error):
            raise ProtocolError("computer_image_result_encoding") from None
        end = result["offset"] + len(data)
        if (not 1 <= len(data) <= COMPUTER_IMAGE_CHUNK_BYTES or end > result["total_bytes"]
                or result["eof"] != (end == result["total_bytes"])
                or base64.b64encode(data).decode("ascii") != result["data_base64"]):
            raise ProtocolError("computer_image_result_bounds")
    elif kind == "sync":
        if set(frame) != {"v", "kind", "after_sequence", "limit"}:
            raise ProtocolError("control_fields")
        _integer(frame["after_sequence"])
        _integer(frame["limit"], 1)
        if frame["limit"] > 128:
            raise ProtocolError("invalid_cursor_or_limit")
    elif kind == "sync_result":
        if set(frame) != {"v", "kind", "receipts"} or type(frame["receipts"]) is not list or len(frame["receipts"]) > 128:
            raise ProtocolError("control_fields")
        previous = 0
        for receipt in frame["receipts"]:
            validate_receipt(receipt)
            if receipt["sequence"] <= previous:
                raise ProtocolError("event_order")
            previous = receipt["sequence"]
    elif kind == "error":
        if set(frame) != {"v", "kind", "code"}:
            raise ProtocolError("control_fields")
        _identifier(frame["code"])
    else:
        raise ProtocolError("unsupported_kind")
    return frame


