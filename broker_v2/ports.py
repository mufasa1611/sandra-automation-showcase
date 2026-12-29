"""Pure trusted host contexts and required execution callbacks.

These values neither authenticate a caller nor issue a service grant. Expiry
bounds the connection/delegation snapshot supplied by the host; it does not
place an expiry date on the separate until-revoked service registration. The
current finite Authorization snapshot guards remain unchanged.

Only a concrete host adapter may validate, dispatch and independently verify an
attempt. A returned callback is local lifecycle evidence, never UI completion.
"""
from dataclasses import dataclass
from typing import Callable

from .contract import Authorization, DeviceBinding, Principal, bounded_identifier, hex_value


def _validate_context(principal, bindings, grants, expires_epoch, now):
    if (not isinstance(principal, Principal) or type(expires_epoch) is not int
            or expires_epoch <= now or not isinstance(bindings, dict)
            or not isinstance(grants, dict) or set(bindings) != set(grants)
            or set(bindings) != set(principal.devices)):
        raise PermissionError('No current trusted client context')
    principal.validate()
    for device, binding in bindings.items():
        grant = grants[device]
        if (not isinstance(binding, DeviceBinding) or not isinstance(grant, Authorization)
                or binding.owner != principal.owner or binding.device != device or binding.enrolled is not True
                or grant.owner != principal.owner or grant.client != principal.client or grant.device != device
                or type(grant.expires_epoch) is not int or grant.expires_epoch <= now
                or not isinstance(grant.operations, frozenset) or not grant.operations):
            raise PermissionError('Invalid current device grant')
        hex_value(binding.identity_sha256)
        hex_value(grant.policy_sha256)


@dataclass(frozen=True)
class ExecutionContext:
    principal: Principal
    bindings: dict
    grants: dict
    expires_epoch: int

    def validate(self, now):
        _validate_context(self.principal, self.bindings, self.grants, self.expires_epoch, now)


@dataclass(frozen=True)
class AccessContext:
    # Positional ordering is retained for the existing trusted host boundary.
    principal: Principal
    bindings: dict
    grants: dict
    tools: frozenset
    expires_epoch: int

    def validate(self, now):
        _validate_context(self.principal, self.bindings, self.grants, self.expires_epoch, now)
        if not isinstance(self.tools, frozenset) or not self.tools:
            raise PermissionError('Finite trusted tool scope required')
        for tool in self.tools:
            bounded_identifier(tool)
        # A transport's catalog must independently reject unknown tool names.


@dataclass(frozen=True)
class ExecutionPorts:
    """An explicit adapter port; no default dispatcher or driver acceptance.

    run_attempt(journal, host_context, operation_id, epoch, binding, grant)
    owns request validation, dispatch and independent verification. The adapter
    records its exact outcome in the existing QueueJournal. Returning a value
    does not transition an operation or assert success. This object alone does
    not enable dispatch in any public catalog or mount.
    """
    run_attempt: Callable

    def __post_init__(self):
        if not callable(self.run_attempt):
            raise ValueError('Explicit host execution callback required')
