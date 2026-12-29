"""Pure host-context and evidence fixtures for canonical tests only."""
from dataclasses import replace
from datetime import datetime,timezone
import base64
import hashlib

from broker_v2.contract import (VERSION,Principal,DeviceBinding,ExecutorBinding,Authorization,Claim,
    canonical,sha,strict_json,validate_request,operation_claims,claims_conflict,
    windows_path,normalize_outcome,validate_result,hex_value)
from broker_v2.ports import AccessContext

NOW=1792330200

OWNER=Principal('owner','client',frozenset({'pc','pc2','pc3'}))

BIND=DeviceBinding('owner','pc','a'*64)

GRANT=Authorization('owner','client','pc','b'*64,
                    frozenset({'file_write','file_read','file_copy','file_mkdir','file_move','file_delete',
                               'local_user_rename','program_close','program_kill','service_control','powershell','sleep','wake'}),NOW+600)

def request(n=1,device='pc',path=r'C:\fixture\a',operation='file_write',arguments=None,risk='routine'):
    return {'version':VERSION,'request_id':f'{n:032x}','correlation_id':'c'*32,
            'owner_id':'owner','client_id':'client','device_id':device,
            'device_identity_sha256':'a'*64,'policy_sha256':'b'*64,'operation':operation,
            'arguments':arguments if arguments is not None else {'path':path,'content_base64':'eA==','expected_sha256':'missing'},
            'risk':risk,'purpose':'Isolated fixture operation; no remote device',
            'expires_at_utc':datetime.fromtimestamp(NOW+300,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}

TOOLS=frozenset({'br2_capabilities','br2_operation_submit','br2_operation_status',
                 'br2_operation_events','br2_operation_receipts','br2_operation_cancel_queued',
                 'br2_operation_lookup'})


def context(client='client',owner='owner',devices=frozenset({'pc'}),tools=TOOLS):
    return AccessContext(replace(OWNER,owner=owner,client=client,devices=devices),
        {d:replace(BIND,owner=owner,device=d) for d in devices},
        {d:replace(GRANT,owner=owner,client=client,device=d) for d in devices},tools,NOW+600)


def evidence_checker(request,facts):
    """Only two bounded typed postconditions are reviewed in this candidate."""
    op=request['operation'];a=request['arguments']
    if op=='file_write':
        keys={'path','exists','sha256','volume_id','file_id','reparse_free'}
        if (not isinstance(facts,dict) or set(facts)!=keys or facts['exists'] is not True
                or facts['reparse_free'] is not True or windows_path(facts['path'])!=a['path']):
            raise ValueError('Verified canonical file identity and existence required')
        for k in ('volume_id','file_id'):
            if not isinstance(facts[k],str) or not 1<=len(facts[k])<=128:raise ValueError('Exact file identity required')
        hex_value(facts['sha256'])
        expected=hashlib.sha256(base64.b64decode(a['content_base64'],validate=True)).hexdigest()
        if facts['sha256']!=expected:raise ValueError('Observed bytes do not match requested content')
    elif op=='local_user_rename':
        if (not isinstance(facts,dict) or set(facts)!={'sid','new_username','old_name_absent','new_name_present'}
                or facts['sid']!=a['expected_sid'] or not isinstance(facts['new_username'],str)
                or facts['new_username'].casefold()!=a['new_username']
                or facts['old_name_absent'] is not True or facts['new_name_present'] is not True):
            raise ValueError('Same SID, new name present and old name absent required')
    else:
        raise ValueError('No reviewed terminal verifier for this operation')
    return True
