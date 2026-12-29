"""Independent structured evidence and immutable canonical completion proofs."""
from contextlib import closing
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from broker_v2.journal import QueueJournal
from broker_v2.verification import ProbeBinding
from broker_v2.contract import ExecutorBinding,canonical,sha
from broker_v2.operation_validation import validate
from tests.broker_v2.fixtures.journal_context import OWNER,BIND,GRANT,NOW,request,evidence_checker


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'journal.sqlite';self.j=QueueJournal(self.path,evidence_checker=evidence_checker)
        self.probe=ProbeBinding('owner','pc','a'*64,'independent-fixture-reader')

    def submit(self,n=1,operation='file_write',arguments=None,risk='routine'):
        r=request(n,operation=operation,arguments=arguments,risk=risk)
        grant=GRANT
        if risk=='sensitive':
            grant=replace(GRANT,sensitive_spec_sha256=sha({**r,'arguments':validate(operation,r['arguments'])}))
        oid=self.j.submit_verified(r,OWNER,BIND,grant,NOW)
        return oid,grant

    def ready(self,state='VERIFYING',operation='file_write',arguments=None,risk='routine'):
        oid,grant=self.submit(operation=operation,arguments=arguments,risk=risk)
        epoch=self.j.claim(OWNER,oid,NOW+1,BIND,grant,NOW)
        self.j.transition(OWNER,oid,epoch,'RUNNING')
        row=self.j.status(OWNER,oid)
        result={'operation_id':oid,'request_id':row['request_id'],'spec_sha256':row['spec_sha256'],'device_id':'pc','ok':True,'exit_code':0}
        e=ExecutorBinding('owner','pc','a'*64,'fixture-session','fixture-boot')
        for i,stage in enumerate(('ACCEPTED','STARTED','FINISHED'),1):
            self.j.receipt(OWNER,oid,e,{'request_id':row['request_id'],'spec_hash':row['spec_sha256'],'device':'pc','stage':stage,
                                    'session':e.session,'boot':e.boot,'sequence':i,'result_hash':sha(result)})
        self.j.transition(OWNER,oid,epoch,state)
        return oid,epoch,result

    def proof(self,oid,epoch,when=NOW+3):
        ch=self.j.begin_probe(OWNER,oid,epoch,self.probe,NOW+2)
        r=self.j.status(OWNER,oid)
        return {'nonce':ch['nonce'],'operation_id':oid,'request_id':r['request_id'],'spec_sha256':r['spec_sha256'],
                'device_id':'pc','recorded_epoch':when,'facts':{'path':r'C:\fixture\a','exists':True,
                'sha256':hashlib.sha256(b'x').hexdigest(),'volume_id':'volume-fixture','file_id':'file-fixture','reparse_free':True}}

    def held(self,oid):
        with closing(sqlite3.connect(self.path)) as c:return c.execute('SELECT count(*) FROM v2_claims WHERE operation_id=?',(oid,)).fetchone()[0]

    def test_normal_verification_releases_only_matching_claim_and_survives_restart(self):
        oid,epoch,result=self.ready();proof=self.proof(oid,epoch)
        other,_=self.submit(2);self.assertIsNone(self.j.claim(OWNER,other,NOW+10,BIND,GRANT,NOW))
        out=self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+4)
        self.assertEqual(out['state'],'COMPLETED');self.assertEqual(self.held(oid),0)
        self.assertEqual(QueueJournal(self.path,evidence_checker=evidence_checker).status(OWNER,oid)['state'],'COMPLETED')
        self.assertEqual(self.j.claim(OWNER,other,NOW+10,BIND,GRANT,NOW),1)

    def test_completion_replay_is_idempotent_and_different_proof_refused(self):
        oid,epoch,result=self.ready();proof=self.proof(oid,epoch)
        self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+4)
        self.assertTrue(self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+100)['replayed'])
        with self.assertRaises(ValueError):self.j.finalize_verified(OWNER,oid,epoch,self.probe,{**proof,'recorded_epoch':NOW+4},result,NOW+5)

    def test_unknown_gets_evidence_but_never_released_or_reconciled(self):
        oid,epoch,result=self.ready(state='UNKNOWN');proof=self.proof(oid,epoch)
        out=self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+4)
        self.assertEqual(out['state'],'UNKNOWN');self.assertEqual(out['decision'],'verified_requires_review');self.assertEqual(self.held(oid),1)
        self.assertEqual(QueueJournal(self.path,evidence_checker=evidence_checker).status(OWNER,oid)['state'],'UNKNOWN')

    def test_receipt_chain_and_exit0_alone_cannot_complete(self):
        oid,_=self.submit();self.j.claim(OWNER,oid,NOW,BIND,GRANT,NOW)
        self.j.transition(OWNER,oid,1,'RUNNING');self.j.transition(OWNER,oid,1,'VERIFYING')
        with self.assertRaises(ValueError):self.j.begin_probe(OWNER,oid,1,self.probe,NOW+2)
        with self.assertRaises(ValueError):self.j.transition(OWNER,oid,1,'COMPLETED')
        self.assertEqual(self.held(oid),1)

    def test_facts_digest_path_reparse_and_file_identity_negatives(self):
        oid,epoch,result=self.ready();proof=self.proof(oid,epoch)
        cases=[{'sha256':'d'*64},{'path':r'C:\other'},{'exists':False},{'reparse_free':False},{'file_id':''},{'volume_id':''}]
        for changed in cases:
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                self.j.finalize_verified(OWNER,oid,epoch,self.probe,{**proof,'facts':{**proof['facts'],**changed}},result,NOW+4)
        self.assertEqual(self.held(oid),1);self.assertEqual(self.j.status(OWNER,oid)['state'],'VERIFYING')

    def test_bound_fresh_challenge_and_result_required(self):
        oid,epoch,result=self.ready();proof=self.proof(oid,epoch)
        for changed in ({'nonce':'0'*32},{'operation_id':2},{'request_id':'f'*32},{'spec_sha256':'f'*64},{'device_id':'pc2'},{'recorded_epoch':NOW}):
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                self.j.finalize_verified(OWNER,oid,epoch,self.probe,{**proof,**changed},result,NOW+4)
        for changed in ({'exit_code':1},{'request_id':'e'*32},{'ok':False}):
            with self.assertRaises(ValueError):self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,{**result,**changed},NOW+4)
        with self.assertRaises(ValueError):self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+62)
        with self.assertRaises(ValueError):self.j.finalize_verified(OWNER,oid,epoch+1,self.probe,proof,result,NOW+4)
        self.assertEqual(self.held(oid),1)

    def test_probe_identity_and_scoped_principal_rejected(self):
        oid,epoch,result=self.ready();proof=self.proof(oid,epoch)
        for p in (replace(self.probe,owner='other'),replace(self.probe,device='pc2'),replace(self.probe,identity_sha256='d'*64),replace(self.probe,role='model')):
            with self.assertRaises(ValueError):self.j.finalize_verified(OWNER,oid,epoch,p,proof,result,NOW+4)
        outside=replace(OWNER,devices=frozenset({'pc2'}))
        with self.assertRaises(ValueError):self.j.begin_probe(outside,oid,epoch,self.probe,NOW+3)
        with self.assertRaises(ValueError):self.j.transition(outside,oid,epoch,'UNKNOWN')
        with self.assertRaises(ValueError):self.j.transition(replace(OWNER,client='other-client'),oid,epoch,'UNKNOWN')

    def test_rename_requires_exact_sid_and_both_name_postconditions(self):
        args={'username':'alpha','new_username':'shared','expected_sid':'S-1-5-21-1-2-3-1001'}
        oid,epoch,result=self.ready(operation='local_user_rename',arguments=args,risk='sensitive')
        proof=self.proof(oid,epoch)
        proof['facts']={'sid':args['expected_sid'],'new_username':'shared','old_name_absent':True,'new_name_present':True}
        for changed in ({'sid':'S-1-5-21-1-2-3-1002'},{'old_name_absent':False},{'new_name_present':False}):
            with self.assertRaises(ValueError):self.j.finalize_verified(OWNER,oid,epoch,self.probe,{**proof,'facts':{**proof['facts'],**changed}},result,NOW+4)
        self.assertEqual(self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+4)['state'],'COMPLETED')

    def test_unsupported_effect_never_releases(self):
        oid,epoch,result=self.ready(operation='sleep',arguments={});proof=self.proof(oid,epoch)
        with self.assertRaises(ValueError):self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+4)
        self.assertEqual(self.held(oid),1)

    def test_short_transaction_outside_probe_does_not_hold_writer(self):
        oid,epoch,result=self.ready();self.proof(oid,epoch)
        with closing(sqlite3.connect(self.path,timeout=.1)) as c:c.execute('BEGIN IMMEDIATE');c.rollback()

    def test_default_or_nontrue_checker_cannot_complete_from_narration(self):
        oid,epoch,result=self.ready();proof=self.proof(oid,epoch)
        for checker in (None,lambda request,facts:None,lambda request,facts:False,
                        lambda request,facts:'model says done'):
            self.j.evidence_checker=checker
            with self.assertRaises(ValueError):
                self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+4)
            self.assertEqual(self.held(oid),1)
            with closing(sqlite3.connect(self.path)) as c:
                self.assertEqual(c.execute('SELECT count(*) FROM v2_verifications').fetchone()[0],0)

    def test_process_crash_at_every_completion_checkpoint_rolls_back_atomically(self):
        oid,epoch,result=self.ready();proof=self.proof(oid,epoch)
        script='''import json,os,sys
from broker_v2.journal import QueueJournal
from broker_v2.verification import ProbeBinding
from broker_v2.contract import Principal
from tests.broker_v2.fixtures.journal_context import evidence_checker
class Crash(QueueJournal):
 def _checkpoint(self,stage):
  if stage==sys.argv[2]:os._exit(27)
j=Crash(sys.argv[1],evidence_checker=evidence_checker)
owner=Principal('owner','client',frozenset({'pc'}))
probe=ProbeBinding('owner','pc','a'*64,'independent-fixture-reader')
j.finalize_verified(owner,1,1,probe,json.loads(sys.argv[3]),json.loads(sys.argv[4]),int(sys.argv[5]))
'''
        for stage in ('proof_written','state_written','claim_released','verification_audited'):
            with self.subTest(stage=stage):
                process=subprocess.run([sys.executable,'-c',script,str(self.path),stage,
                    canonical(proof),canonical(result),str(NOW+4)],capture_output=True,text=True,timeout=4)
                self.assertEqual(process.returncode,27,process.stderr)
                reopened=QueueJournal(self.path)
                self.assertEqual(reopened.status(OWNER,oid)['state'],'VERIFYING')
                self.assertEqual(self.held(oid),1)
                with closing(sqlite3.connect(self.path)) as c:
                    self.assertEqual(c.execute('SELECT count(*) FROM v2_verifications').fetchone()[0],0)
                    self.assertEqual(c.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        self.j.finalize_verified(OWNER,oid,epoch,self.probe,proof,result,NOW+4)
        self.assertEqual(self.held(oid),0)
