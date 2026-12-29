"""Compatibility import for the single existing Dispatcher journal; starts nothing."""
import sys
from .dispatcher import journal as _implementation

sys.modules[__name__] = _implementation
