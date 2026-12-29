"""Sandra Visual Control V2: time-scoped Windows control capability policy.

No Windows input is performed here. Local consent state must be independently
verified by the interactive host. Sensitive actions remain disabled until a
cryptographically verifiable, action-bound human-approval issuer exists.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
import time
import unicodedata

from .geometry import (
    PolicyError, check, integer, identifier, ID, TOKEN, Layout, Capture
)

ALLOWED_SHORTCUTS = frozenset({
    "CTRL+A", "CTRL+C", "CTRL+V", "CTRL+X", "CTRL+Z", "CTRL+Y",
    "CTRL+F", "CTRL+S", "CTRL+O", "CTRL+N", "CTRL+TAB",
    "CTRL+SHIFT+TAB", "ALT+TAB", "ALT+F4", "ESC", "ENTER",
    "TAB", "SHIFT+TAB", "F2", "F5", "HOME", "END", "BACKSPACE",
    "DELETE", "PAGEUP", "PAGEDOWN", "UP", "DOWN", "LEFT", "RIGHT",
    "CTRL+SHIFT+S", "CTRL+P", "CTRL+W", "CTRL+L", "CTRL+T", "CTRL+SHIFT+T",
    "CTRL+HOME", "CTRL+END", "CTRL+LEFT", "CTRL+RIGHT",
    "SHIFT+HOME", "SHIFT+END", "SHIFT+LEFT", "SHIFT+RIGHT", "SHIFT+UP", "SHIFT+DOWN",
    "CTRL+SHIFT+HOME", "CTRL+SHIFT+END", "CTRL+SHIFT+LEFT", "CTRL+SHIFT+RIGHT",
    "ALT+LEFT", "ALT+RIGHT", "ALT+SPACE",
})


def allows_shortcut(shortcut, *, native=False):
    if type(shortcut) is not str:
        return False
    if shortcut in ALLOWED_SHORTCUTS:
        return True
    if native:
        from endpoint_protocol.contract import is_windows_shortcut
        return is_windows_shortcut(shortcut)
    return False


SENSITIVE = frozenset({
    "delete_data", "change_security", "install_software", "admin",
    "send_message", "upload_file", "financial_action",
    "credential_entry", "system_restart", "sensitive_export",
    "irreversible_change",
})
STANDARD = frozenset({
    "screen_capture", "mouse_move", "mouse_click", "mouse_drag",
    "mouse_scroll", "keyboard_type", "keyboard_shortcut", "keyboard_layout",
    "window_list", "window_focus", "app_launch",
})
VIEWS = frozenset({"observe_only", "observe_and_control"})
KEYBOARD_LANGUAGES = frozenset({'ar','de','en'})
MAX_TEXT_SCALARS = 400
PROGRESS_PHASES = frozenset({'ready','observing','analyzing','acting','verifying',
                            'waiting','reconnecting','completed','failed'})


def validate_progress(phase, detail, lease_seconds):
    """A visible bounded idle lease, never an extension of session duration."""
    check(type(phase) is str and phase in PROGRESS_PHASES,'invalid_progress_phase')
    check(type(detail) is str and len(detail)<=160 and
          not any(ord(c)<32 or 0x7f<=ord(c)<=0x9f or 0xd800<=ord(c)<=0xdfff
                  or c in '\u2028\u2029' or unicodedata.category(c)=='Cf' for c in detail),'invalid_progress_detail')
    check(len(detail.encode('utf-16-le'))//2<=160,'invalid_progress_detail')
    integer(lease_seconds,1,90)


def validate_keyboard_layout(value, requested_language):
    """Check native observations without inferring a physical keyboard type."""
    check(type(value) is dict and set(value)=={'requested_language','active_layout','active_language',
          'installed_layouts','hardware','verified'},'invalid_keyboard_layout')
    check(type(requested_language) is str and requested_language in KEYBOARD_LANGUAGES
          and value['requested_language']==requested_language and value['active_language']==requested_language
          and value['verified'] is True,'invalid_keyboard_layout')
    hardware=value['hardware']
    check(type(hardware) is dict and set(hardware)=={'type','subtype','function_keys'},'invalid_keyboard_layout')
    integer(hardware['type'],1,255);integer(hardware['subtype'],0,65535);integer(hardware['function_keys'],1,256)
    pattern=re.compile(r'[a-f0-9]{16}\Z',re.ASCII)
    check(type(value['active_layout']) is str and pattern.fullmatch(value['active_layout']) is not None,
          'invalid_keyboard_layout')
    installed=value['installed_layouts']
    check(type(installed) is list and 1<=len(installed)<=64,'invalid_keyboard_layout')
    identifiers=set()
    for layout in installed:
        check(type(layout) is dict and set(layout)=={'layout','language'}
              and type(layout['layout']) is str and pattern.fullmatch(layout['layout']) is not None
              and type(layout['language']) is str and layout['language'] in KEYBOARD_LANGUAGES
              and layout['layout'] not in identifiers,'invalid_keyboard_layout')
        identifiers.add(layout['layout'])
    check({'layout':value['active_layout'],'language':requested_language} in installed,'invalid_keyboard_layout')
    return {**value,'hardware':dict(hardware),'installed_layouts':[dict(layout) for layout in installed]}


@dataclass(frozen=True)
class Consent:
    """A time-scoped local Windows permission grant, not permanent elevation."""

    session_id: str
    actor: str
    device_id: str
    mode: str
    monitor_ids: tuple[str, ...]
    expires_at: float
    local_approved: bool
    indicator_visible: bool
    local_stop_ready: bool
    halted: bool = False

    def __post_init__(self):
        identifier(self.session_id, TOKEN)
        identifier(self.device_id)
        check(type(self.actor) is str and 1 <= len(self.actor) <= 256, "invalid_actor")
        check(self.mode in VIEWS, "invalid_mode")
        check(type(self.monitor_ids) is tuple and 1 <= len(self.monitor_ids) <= 16,
              "invalid_monitor_scope")
        check(len(set(self.monitor_ids)) == len(self.monitor_ids), "invalid_monitor_scope")
        for value in self.monitor_ids:
            identifier(value)
        check(type(self.expires_at) in (int, float) and math.isfinite(self.expires_at),
              "invalid_expiry")
        for value in (self.local_approved, self.indicator_visible,
                      self.local_stop_ready, self.halted):
            check(type(value) is bool, "invalid_grant")

    def authorize(self, action, monitor_id, now, *, sensitive=None, action_approval=None):
        check(type(now) in (float, int) and math.isfinite(now), "invalid_timestamp")
        check(not self.halted and now < self.expires_at, "session_expired")
        check(self.local_approved and self.indicator_visible and self.local_stop_ready,
              "local_consent_required")
        check(monitor_id in self.monitor_ids, "monitor_not_granted")
        check(action in STANDARD, "action_denied")
        if action != "screen_capture":
            check(self.mode == "observe_and_control", "observe_only_required")
        if sensitive is not None:
            check(sensitive in SENSITIVE, "invalid_sensitive_classification")
            # A model-supplied approval string is not a trusted human approval.
            # Sensitive actions fail closed until a dedicated broker-issued,
            # one-use action-bound approval service is implemented and tested.
            raise PolicyError("sensitive_action_requires_confirmation")


class Gate:
    """Fail-closed one-action policy/anti-replay check, independent of the model."""

    def __init__(self, layout, consent, *, max_capture_age=5, now=time.time,
                 approved_apps=()):
        check(layout.device_id == consent.device_id, "identity_mismatch")
        check(all(mid in {m.id for m in layout.monitors} for mid in consent.monitor_ids),
              "unknown_monitor")
        check(0 < max_capture_age <= 10, "invalid_capture_age")
        self.layout = layout
        self.consent = consent
        self.max_capture_age = max_capture_age
        self.now = now
        self.approved_apps = frozenset(approved_apps)
        self.used_requests = set()

    def _once(self, request_id):
        identifier(request_id, TOKEN)
        check(request_id not in self.used_requests, "duplicate_request")
        check(len(self.used_requests) < 1024, "request_limit")
        self.used_requests.add(request_id)

    def resolve(self, capture, action, request_id, *, x=None, y=None,
                end_x=None, end_y=None, button=None, clicks=None,
                scroll_y=None, scroll_x=None, text=None, shortcut=None,
                app_id=None, window_id=None, language=None, sensitive=None,
                action_approval=None):
        """Returns *validated intent*, not an executed result."""
        now = self.now()
        if sensitive == 'credential_entry':
            raise PolicyError('credential_entry_denied')
        self.consent.authorize(action, capture.monitor_id, now,
                               sensitive=sensitive, action_approval=action_approval)
        check(capture.session_id == self.consent.session_id and
              capture.device_id == self.consent.device_id, "identity_mismatch")
        check(capture.topology_revision == self.layout.revision, "topology_changed")
        check(0 <= now - capture.captured_at <= self.max_capture_age, "stale_capture")
        point_actions = {"mouse_move", "mouse_click", "mouse_drag", "mouse_scroll"}
        result = {"action": action, "monitor_id": capture.monitor_id,
                  "topology_revision": self.layout.revision}
        if action in point_actions:
            check(x is not None and y is not None, "missing_coordinates")
            px, py = capture.pixel_on_desktop(self.layout, x, y)
            result["desktop_x"], result["desktop_y"] = px, py
            result["sendinput_x"], result["sendinput_y"] = self.layout.normalize(px, py)
        if action == "mouse_click":
            check(button in ("left", "right", "middle"), "invalid_mouse_button")
            check(clicks in (1, 2), "invalid_click_count")
            result["button"], result["clicks"] = button, clicks
        elif action == "mouse_drag":
            check(end_x is not None and end_y is not None, "missing_coordinates")
            ex, ey = capture.pixel_on_desktop(self.layout, end_x, end_y)
            result["end_x"], result["end_y"] = ex, ey
            result["end_sendinput_x"], result["end_sendinput_y"] = self.layout.normalize(ex, ey)
            check(button in ("left", "right"), "invalid_mouse_button")
            result["button"] = button
        elif action == "mouse_scroll":
            integer(scroll_y, -1200, 1200)
            integer(scroll_x, -1200, 1200)
            result["scroll_y"], result["scroll_x"] = scroll_y, scroll_x
        elif action == "keyboard_type":
            check(type(text) is str and 1 <= len(text) <= MAX_TEXT_SCALARS, "invalid_text")
            check(not any(ord(c) < 32 and c not in "\n\t" for c in text), "invalid_text")
            # A potential password/payment field requires user input instead.
            check(sensitive != "credential_entry", "credential_entry_denied")
            result["text"] = text
        elif action == "keyboard_shortcut":
            check(type(shortcut) is str and shortcut in ALLOWED_SHORTCUTS,
                  "shortcut_denied")
            result["shortcut"] = shortcut
        elif action == 'keyboard_layout':
            check(type(language) is str and language in KEYBOARD_LANGUAGES,'invalid_keyboard_language')
            result['language']=language
        elif action == "app_launch":
            check(type(app_id) is str and app_id in self.approved_apps,
                  "app_not_approved")
            result["app_id"] = app_id
        elif action == "window_focus":
            check(type(window_id) is str and TOKEN.fullmatch(window_id) is not None,
                  "invalid_window_id")
            result["window_id"] = window_id
        else:
            check(action in ("screen_capture", "mouse_move", "window_list"),
                  "unexpected_arguments")
        self._once(request_id)
        return result
