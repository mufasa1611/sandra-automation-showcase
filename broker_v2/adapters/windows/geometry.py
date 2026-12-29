"""Sandra Visual Control V2: deterministic multi-display geometry and action fencing.

Pure Python / no Windows or network access. A Windows interactive process must
provide the trusted monitors; results of an SSH console session are NOT trusted.
This module validates coordinate and capability claims before a native driver
is allowed to receive one action. It never performs any input on its own.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import math
import re
import time

ID = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
TOKEN = re.compile(r"[a-f0-9]{32,64}\Z")
class PolicyError(ValueError):
    """Reject request with a machine-readable non-sensitive code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def check(value, code):
    if not value:
        raise PolicyError(code)


def integer(value, low, high):
    check(type(value) is int and low <= value <= high, "invalid_request")
    return value


def identifier(value, pattern=ID):
    check(type(value) is str and pattern.fullmatch(value) is not None,
          "invalid_identifier")
    return value


@dataclass(frozen=True)
class Monitor:
    """Physical virtual-desktop coordinates from the *interactive* Windows session."""

    id: str
    left: int
    top: int
    width: int
    height: int
    dpi_x: int
    dpi_y: int
    primary: bool = False
    rotation: int = 0

    def __post_init__(self):
        identifier(self.id)
        for item in (self.left, self.top):
            integer(item, -131072, 131072)
        integer(self.width, 32, 32768)
        integer(self.height, 32, 32768)
        check(self.width * self.height <= 33554432, "display_size_unsupported")
        integer(self.dpi_x, 48, 768)
        integer(self.dpi_y, 48, 768)
        check(type(self.primary) is bool, "invalid_request")
        check(type(self.rotation) is int and self.rotation in (0, 90, 180, 270),
              "invalid_rotation")

    @property
    def right(self):
        return self.left + self.width

    @property
    def bottom(self):
        return self.top + self.height

    def contains(self, x, y):
        return self.left <= x < self.right and self.top <= y < self.bottom

    def public(self):
        return {
            "monitor_id": self.id, "primary": self.primary,
            "left": self.left, "top": self.top,
            "width": self.width, "height": self.height,
            "dpi_x": self.dpi_x, "dpi_y": self.dpi_y,
            "rotation_degrees": self.rotation,
        }


@dataclass(frozen=True)
class Layout:
    """One trusted active Windows console user session, never SSH's WinDisc."""

    device_id: str
    user_session_id: int
    monitors: tuple[Monitor, ...]
    revision: str

    def __post_init__(self):
        identifier(self.device_id)
        integer(self.user_session_id, 1, 65535)
        check(type(self.monitors) is tuple and 1 <= len(self.monitors) <= 16,
              "display_count_unsupported")
        check(len({m.id for m in self.monitors}) == len(self.monitors),
              "duplicate_display")
        check(sum(m.primary for m in self.monitors) == 1, "primary_display_invalid")
        for index, monitor in enumerate(self.monitors):
            for other in self.monitors[index + 1:]:
                overlaps = (monitor.left < other.right and other.left < monitor.right
                            and monitor.top < other.bottom and other.top < monitor.bottom)
                check(not overlaps, "display_overlap")
        identifier(self.revision, TOKEN)

    def monitor(self, monitor_id):
        for m in self.monitors:
            if m.id == monitor_id or (monitor_id == "primary" and m.primary):
                return m
        raise PolicyError("unknown_monitor")

    @property
    def bounds(self):
        left = min(m.left for m in self.monitors)
        top = min(m.top for m in self.monitors)
        right = max(m.right for m in self.monitors)
        bottom = max(m.bottom for m in self.monitors)
        return left, top, right - left, bottom - top

    @classmethod
    def create(cls, device_id, user_session_id, monitors):
        items = tuple(monitors)
        serial = {
            "device_id": device_id,
            "session": user_session_id,
            "monitors": [m.public() for m in sorted(items, key=lambda x: x.id)],
        }
        revision = sha256(json.dumps(serial, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()
        return cls(device_id, user_session_id, items, revision)

    def normalize(self, absolute_x, absolute_y):
        """Select the midpoint of the exact Windows floor-quantized pixel bucket."""
        left, top, width, height = self.bounds
        integer(absolute_x, left, left + width - 1)
        integer(absolute_y, top, top + height - 1)
        check(width<=65536 and height<=65536,'virtual_desktop_span_unsupported')
        def center(offset,span):
            first=(offset*65536+span-1)//span
            following=((offset+1)*65536+span-1)//span
            return first+(following-first)//2
        return center(absolute_x-left,width),center(absolute_y-top,height)

    def on_monitor(self, monitor_id, x, y):
        m = self.monitor(monitor_id)
        integer(x, 0, m.width - 1)
        integer(y, 0, m.height - 1)
        return m.left + x, m.top + y


@dataclass(frozen=True)
class Capture:
    session_id: str
    device_id: str
    monitor_id: str
    topology_revision: str
    image_width: int
    image_height: int
    captured_at: float
    capture_id: str
    crop_x: int = 0
    crop_y: int = 0
    source_width: int | None = None
    source_height: int | None = None

    def __post_init__(self):
        identifier(self.session_id, TOKEN)
        identifier(self.capture_id, TOKEN)
        identifier(self.device_id)
        identifier(self.monitor_id)
        identifier(self.topology_revision, TOKEN)
        integer(self.image_width, 1, 32768)
        integer(self.image_height, 1, 32768)
        check(type(self.captured_at) in (float, int) and math.isfinite(self.captured_at),
              "invalid_timestamp")
        integer(self.crop_x,0,32767)
        integer(self.crop_y,0,32767)
        if self.source_width is not None:
            integer(self.source_width,1,32768)
        if self.source_height is not None:
            integer(self.source_height,1,32768)
        check((self.source_width is None) == (self.source_height is None),'invalid_crop')

    def pixel_on_desktop(self, layout, x, y):
        check(self.device_id == layout.device_id and
              self.topology_revision == layout.revision, "topology_changed")
        monitor = layout.monitor(self.monitor_id)
        width=self.source_width if self.source_width is not None else monitor.width
        height=self.source_height if self.source_height is not None else monitor.height
        check(self.crop_x+width <= monitor.width and self.crop_y+height <= monitor.height,'invalid_crop')
        integer(x, 0, self.image_width - 1)
        integer(y, 0, self.image_height - 1)
        px = self.crop_x + round(x * (width - 1) / max(1, self.image_width - 1))
        py = self.crop_y + round(y * (height - 1) / max(1, self.image_height - 1))
        return layout.on_monitor(monitor.id, px, py)

    def desktop_to_dip(self,layout,x,y):
        """Monitor-local DIP. A mixed-DPI desktop has no single global DIP scale."""
        px,py=self.pixel_on_desktop(layout,x,y)
        monitor=layout.monitor(self.monitor_id)
        return ((px-monitor.left)*96/monitor.dpi_x,(py-monitor.top)*96/monitor.dpi_y)
