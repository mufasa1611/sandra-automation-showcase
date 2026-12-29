"""Canonical Broker V2 internal operation values and guards. No I/O.

This preserves the frozen internal wire format and host-derived operation hash.
The finite Authorization snapshot is a temporary trusted host connection context;
its expiry is not the lifetime of the persistent, revocable service grant. That
separation belongs to host auth integration. Request expiry remains a distinct
bounded operation deadline. Values here authenticate no token, host or approval.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import ntpath
import re

from .operation_validation import validate as validate_management
from .desktop_contract import DESKTOP_OPERATIONS, DESKTOP_VERSION, validate_desktop_arguments
from .management_contract import (MANAGEMENT_VERSION, MANAGEMENT_OPERATIONS, POWER_OPERATIONS,
                                  PC_OPERATIONS, READ_OPERATIONS, validate_pc_arguments,
                                  minimum_sensitive)

VERSION = '2.0-draft2'
HEX32 = re.compile(r'[a-f0-9]{32}\Z')
HEX64 = re.compile(r'[a-f0-9]{64}\Z')
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
OPERATIONS = frozenset({'file_read','file_write','file_mkdir','file_copy','file_move','file_delete',
                        'local_user_rename','service_control','program_close','program_kill',
                        'powershell','sleep','wake'})
REQUIRED = frozenset({'version','request_id','correlation_id','owner_id','client_id','device_id',
                      'device_identity_sha256','policy_sha256','operation','arguments','risk',
                      'purpose','expires_at_utc'})


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)


def sha(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def bounded_identifier(value):
    if not isinstance(value,str) or not IDENTIFIER.fullmatch(value):
        raise ValueError('Invalid bounded identity')
    return value


def hex_value(value, pattern=HEX64):
    if not isinstance(value,str) or not pattern.fullmatch(value):
        raise ValueError('Invalid digest or request ID')
    return value


def strict_json(raw):
    if not isinstance(raw,str) or len(raw.encode())>131072:
        raise ValueError('Bounded JSON text required')
    def pairs(values):
        out={}
        for k,v in values:
            if k in out:raise ValueError('Duplicate JSON key')
            out[k]=v
        return out
    def invalid_constant(value):raise ValueError('Non-finite JSON number')
    try:return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid_constant)
    except (RecursionError,OverflowError) as e:raise ValueError('Invalid JSON depth') from e


@dataclass(frozen=True)
class Principal:
    owner: str
    client: str
    devices: frozenset = frozenset()

    def validate(self):
        bounded_identifier(self.owner);bounded_identifier(self.client)
        if not isinstance(self.devices,frozenset) or not self.devices or len(self.devices)>64:
            raise ValueError('Finite principal device scope required')
        for device in self.devices:bounded_identifier(device)


@dataclass(frozen=True)
class DeviceBinding:
    owner: str
    device: str
    identity_sha256: str
    enrolled: bool = True
    protected: bool = False


@dataclass(frozen=True)
class Authorization:
    owner: str
    client: str
    device: str
    policy_sha256: str
    operations: frozenset
    expires_epoch: int
    sensitive_spec_sha256: str = ''
    management_policy_sha256: str = ''


@dataclass(frozen=True)
class ExecutorBinding:
    owner: str
    device: str
    identity_sha256: str
    session: str
    boot: str


@dataclass(frozen=True,order=True)
class Claim:
    scope: str
    kind: str
    key: str
    mode: str = 'X'

    def validate(self):
        if (not isinstance(self.scope,str) or self.scope!='*' and not re.fullmatch(r'(?:device|host|storage|network):[A-Za-z0-9_.:-]{1,128}',self.scope)
                or self.kind not in {'global','file','tree','user','service','process','shared'}
                or not isinstance(self.key,str) or not 1<=len(self.key)<=512
                or any(ord(c)<32 for c in self.key) or self.mode not in {'R','X'}
                or self.kind=='global' and (self.key!='*' or self.mode!='X')):
            raise ValueError('Invalid resource claim')


def windows_path(value):
    if (not isinstance(value,str) or not re.match(r'^[A-Za-z]:[\\/]',value)
            or len(value)>512 or any(ord(c)<32 for c in value)
            or any(c in value[2:] for c in ':*?"<>|')):
        raise ValueError('Absolute unambiguous local Windows path required')
    parts=re.split(r'[\\/]',value[3:])
    for p in parts:
        stem=p.split('.')[0]
        if (p in ('.','..') or p.endswith((' ','.'))
                or re.search(r'~[0-9]',p)
                or re.fullmatch(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9¹²³]|LPT[1-9¹²³])',stem,re.I)):
            raise ValueError('Reserved device name or path alias refused')
    return ntpath.normcase(ntpath.normpath(value))


def claims_conflict(first,second):
    if not first or not second:raise ValueError('Empty resource set')
    for c in (*first,*second):c.validate()
    for a in first:
        for b in second:
            if a.scope!=b.scope and '*' not in (a.scope,b.scope):continue
            if a.kind=='global' or b.kind=='global':return True
            if a.mode==b.mode=='R':continue
            if a.kind in {'file','tree'} and b.kind in {'file','tree'}:
                if a.key==b.key:return True
                if a.kind=='tree' and b.key.startswith(a.key.rstrip('\\')+'\\'):return True
                if b.kind=='tree' and a.key.startswith(b.key.rstrip('\\')+'\\'):return True
            elif a.kind==b.kind and a.key==b.key:return True
    return False


def operation_claims(device,operation,args,shared=()):
    """Shared dependencies come from a reviewed adapter, never request payload."""
    bounded_identifier(device)
    def c(kind,key,mode='X'):return Claim('device:'+device,kind,key,mode)
    if operation in DESKTOP_OPERATIONS:
        # Session/capture/status calls also mutate provider session state. One
        # device-wide exclusive key fences every desktop alias against power.
        mine=[c('shared','desktop_input')]
    elif operation in {'file_list','file_stat','file_read','file_write','file_mkdir','file_copy','file_move','file_delete'}:
        src=windows_path(args['path'])
        mine=[c('tree' if operation in {'file_list','file_mkdir'} else 'file',src,
                'R' if operation in {'file_list','file_stat','file_read','file_copy'} else 'X')]
        if operation in {'file_copy','file_move'}:mine.append(c('file',windows_path(args['destination'])))
    elif operation=='local_user_rename':
        mine=[c('user',n.casefold()) for n in (args['username'],args['new_username'])]
    else:
        # Unreviewed process/service cross-effects, scripts and power own device.
        mine=[c('global','*')]
    for r in shared:
        if not isinstance(r,Claim):raise ValueError('Reviewed shared claim required')
        r.validate()
        if r.scope.startswith('device:'):raise ValueError('Shared context cannot impersonate another device')
        mine.append(r)
    out=tuple(sorted(set(mine)))
    for r in out:r.validate()
    return out


def validate_request(value,principal,binding,authorization,now):
    if isinstance(value,str):value=strict_json(value)
    managed=isinstance(value,dict) and value.get('version')==MANAGEMENT_VERSION
    required=REQUIRED | {'management_policy_sha256'} if managed else REQUIRED
    if not isinstance(value,dict) or set(value)!=required:raise ValueError('Exact request fields required')
    if not isinstance(principal,Principal) or not isinstance(binding,DeviceBinding) or not isinstance(authorization,Authorization):
        raise ValueError('Trusted adapter contexts required')
    principal.validate()
    if type(now) not in (float,int) or not math.isfinite(now):raise ValueError('Finite server clock required')
    for k in ('owner_id','client_id','device_id'):bounded_identifier(value[k])
    for k in ('device_identity_sha256','policy_sha256'):hex_value(value[k])
    if managed:
        hex_value(value['management_policy_sha256'])
        if value['management_policy_sha256'] != authorization.management_policy_sha256:
            raise ValueError('Management policy is not the current host policy')
    for k in ('request_id','correlation_id'):hex_value(value[k],HEX32)
    desktop=value['version']==DESKTOP_VERSION
    managed=value['version']==MANAGEMENT_VERSION
    operations=DESKTOP_OPERATIONS if desktop else PC_OPERATIONS if managed else OPERATIONS
    if (value['version'] not in (VERSION,DESKTOP_VERSION,MANAGEMENT_VERSION) or not isinstance(value['operation'],str) or value['operation'] not in operations
            or not isinstance(value['arguments'],dict) or not isinstance(value['risk'],str) or value['risk'] not in {'routine','sensitive'}
            or not isinstance(value['purpose'],str) or not 8<=len(value['purpose'])<=1000
            or any(ord(c)<32 for c in value['purpose'])):
        raise ValueError('Invalid operation contract')
    if (value['owner_id']!=principal.owner or value['client_id']!=principal.client
            or binding.owner!=principal.owner or binding.device!=value['device_id'] or binding.device not in principal.devices
            or binding.identity_sha256!=value['device_identity_sha256']
            or binding.enrolled is not True or binding.protected is not False):
        raise ValueError('Request identity is not the verified enrollment')
    if (authorization.owner!=principal.owner or authorization.client!=principal.client
            or authorization.device!=binding.device or authorization.policy_sha256!=value['policy_sha256']
            or not isinstance(authorization.operations,frozenset) or not authorization.operations or len(authorization.operations)>64
            or type(authorization.expires_epoch) is not int or authorization.expires_epoch<=now
            or value['operation'] not in authorization.operations):
        raise ValueError('Operation not authorized by current finite grant')
    date=value['expires_at_utc']
    if not isinstance(date,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',date):raise ValueError('UTC request expiry required')
    try:expires=datetime.strptime(date,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp()
    except ValueError as e:raise ValueError('Invalid UTC date') from e
    if not now<expires<=min(now+600,authorization.expires_epoch):raise ValueError('Request expired or exceeds grant')
    op=value['operation']
    if desktop:
        args=validate_desktop_arguments(op,value['arguments'])
    elif managed:
        args=validate_pc_arguments(op,value['arguments'])
        for k in ('path','destination'):
            if k in args:args[k]=windows_path(args[k])
    elif op in {'sleep','wake'}:
        if value['arguments']:raise ValueError('Power arguments must be empty in draft2')
        args={}
    else:
        args=validate_management(op,value['arguments'])
        for k in ('path','destination'):
            if k in args:args[k]=windows_path(args[k])
    expected_sensitive=(op in {'local_user_rename','file_delete','program_kill','service_control','powershell'}
                        or op=='file_write' and args['expected_sha256']!='missing')
    if managed:
        expected_sensitive=minimum_sensitive(op,args)
    if expected_sensitive and value['risk']!='sensitive':raise ValueError('Client cannot lower operation risk')
    normalized={**value,'arguments':args}
    spec_hash=sha(normalized)
    if value['risk']=='sensitive' and authorization.sensitive_spec_sha256!=spec_hash:
        raise ValueError('Sensitive approval does not bind this exact immutable spec')
    return normalized,spec_hash


def normalize_outcome(value):
    """After dispatch, malformed, conflicting or code-only unknown stays unknown."""
    if (not isinstance(value,dict) or type(value.get('ok')) is not bool
            or value.get('status')=='outcome_unknown' or value.get('code')=='outcome_unknown'):
        return {'state':'UNKNOWN','outcome':'indeterminate','verified':False}
    return {'state':'VERIFYING','outcome':'requires_review','verified':False}


def validate_result(value,request,spec_hash):
    required={'version','operation_id','request_id','correlation_id','owner_id','device_id','spec_sha256',
              'state','outcome','exit_code','stdout_ref','stderr_ref','artifacts','verification','delivery','timing'}
    if not isinstance(value,dict) or set(value)!=required:raise ValueError('Exact result envelope required')
    if (value['version']!=VERSION or type(value['operation_id']) is not int or value['operation_id']<1
            or any(value[k]!=request[k] for k in ('request_id','correlation_id','owner_id','device_id'))
            or value['spec_sha256']!=spec_hash):raise ValueError('Result identity/spec mismatch')
    states={'QUEUED','CLAIMED','RUNNING','VERIFYING','COMPLETED','FAILED','UNKNOWN','REVIEW_REQUIRED','CANCELLED','RECONCILED'}
    outcomes={'proven_completed','proven_not_executed','still_running','indeterminate','requires_review'}
    if not isinstance(value['state'],str) or not isinstance(value['outcome'],str) or value['state'] not in states or value['outcome'] not in outcomes:raise ValueError('Invalid result state')
    if value['exit_code'] is not None and type(value['exit_code']) is not int:raise ValueError('Invalid exit code')
    for k in ('stdout_ref','stderr_ref'):
        if value[k] is not None and (not isinstance(value[k],str) or not 1<=len(value[k])<=512):raise ValueError('Bounded artifact reference required')
    if (not isinstance(value['artifacts'],list) or len(value['artifacts'])>32
            or not all(isinstance(value[k],dict) for k in ('verification','delivery','timing'))):raise ValueError('Invalid result metadata')
    for a in value['artifacts']:
        if not isinstance(a,dict) or set(a)!={'ref','sha256','media_type','size'}:raise ValueError('Invalid artifact')
        hex_value(a['sha256'])
        if type(a['size']) is not int or a['size']<0:raise ValueError('Invalid artifact size')
        if any(not isinstance(a[k],str) or not 1<=len(a[k])<=512 for k in ('ref','media_type')):raise ValueError('Invalid artifact reference')
    if value['state'] in {'COMPLETED','FAILED','RECONCILED'}:
        raise ValueError('Draft2 has no authoritative terminal verifier; no terminal success claim')
    if value['outcome'] in {'proven_completed','proven_not_executed'}:raise ValueError('Unverified outcome claim')
    if value['state'] in {'UNKNOWN','REVIEW_REQUIRED'} and value['outcome'] not in {'indeterminate','requires_review'}:
        raise ValueError('Contradictory unknown outcome')
    verification=value['verification']
    if (set(verification)!={'state','evidence_refs'} or not isinstance(verification['state'],str) or verification['state'] not in {'unverified','pending','indeterminate'}
            or not isinstance(verification['evidence_refs'],list) or len(verification['evidence_refs'])>32
            or any(not isinstance(s,str) or not 1<=len(s)<=512 for s in verification['evidence_refs'])):
        raise ValueError('Draft2 cannot assert verified success')
    if (set(value['delivery'])!={'state','evidence_ref'} or not isinstance(value['delivery'].get('state'),str)
            or value['delivery'].get('state') not in {'not_sent','accepted_by_ntfy','received_by_router','displayed_on_pc','user_replied','phone_ack_if_supported'}):
        raise ValueError('Invalid independent delivery state')
    delivery=value['delivery']
    if delivery['evidence_ref'] is not None and (not isinstance(delivery['evidence_ref'],str) or not 1<=len(delivery['evidence_ref'])<=512):raise ValueError('Invalid delivery evidence')
    if delivery['state']!='not_sent' and not delivery['evidence_ref']:raise ValueError('Delivery observation requires its own evidence')
    timing=value['timing']
    if set(timing)!={'received_utc','monotonic_duration_ms','clock_uncertainty_ms','conflicting_sources'}:
        raise ValueError('Explicit timing fields required')
    if not isinstance(timing['received_utc'],str):raise ValueError('UTC ingress timestamp required')
    try:
        parsed=datetime.strptime(timing['received_utc'],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
    except ValueError as e:raise ValueError('Invalid UTC ingress timestamp') from e
    for k in ('monotonic_duration_ms','clock_uncertainty_ms'):
        if type(timing[k]) not in (int,float) or not math.isfinite(timing[k]) or timing[k]<0:raise ValueError('Bounded same-host timing required')
    if (not isinstance(timing['conflicting_sources'],list) or len(timing['conflicting_sources'])>16
            or any(not isinstance(ref,str) or not 1<=len(ref)<=512 for ref in timing['conflicting_sources'])):
        raise ValueError('Preserve bounded references to conflicting clocks')
    if len(canonical(value).encode())>65536:raise ValueError('Result too large')
    return value
