"""Canonical scoped journal bindings, receipts and claim atomicity."""
from contextlib import closing
from dataclasses import replace
import concurrent.futures
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from broker_v2.journal import QueueJournal
from broker_v2.contract import ExecutorBinding,Claim,canonical,sha
from tests.broker_v2.fixtures.journal_context import NOW,OWNER,BIND,GRANT,request


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'journal.sqlite'


class JournalTests(Fixture):
    def setUp(self):super().setUp();self.j=QueueJournal(self.path)

    def submit(self,n=1,device='pc',path=r'C:\fixture\a',shared=()):
        return self.j.submit_verified(request(n,device,path),OWNER,replace(BIND,device=device),replace(GRANT,device=device),NOW,shared)

    def claim(self,oid,device='pc',grant=None):
        return self.j.claim(OWNER,oid,NOW+30,replace(BIND,device=device),grant or replace(GRANT,device=device),NOW)

    def test_active_original_requires_live_claim_original_client_and_coordinator(self):
        oid=self.submit()
        with self.assertRaises(ValueError):self.j.active_original(OWNER,oid)
        epoch=self.claim(oid)
        with self.assertRaises(ValueError):self.j.active_original(OWNER,oid)
        future=concurrent.futures.Future()
        self.j.register_attempt_future(OWNER,oid,epoch,future)
        current=self.j.active_original(OWNER,oid)
        self.assertEqual(current['epoch'],epoch)
        self.assertEqual(current['request']['request_id'],request(1,'pc',r'C:\fixture\a')['request_id'])
        with self.assertRaises(ValueError):
            self.j.active_original(replace(OWNER,client='client2'),oid)
        with self.assertRaises(ValueError):
            QueueJournal(self.path).active_original(OWNER,oid)
        self.j.transition(OWNER,oid,epoch,'UNKNOWN',{'disconnect':'fixture'})
        with self.assertRaises(ValueError):self.j.active_original(OWNER,oid)

    def test_same_owner_other_registered_client_queries_and_wrong_owner_scope_rejected(self):
        a=self.submit();p=replace(OWNER,client='client2')
        self.assertEqual(self.j.status(p,a)['origin_client'],'client')
        for p in (replace(OWNER,owner='other'),replace(OWNER,devices=frozenset({'pc2'}))):
            with self.assertRaises(ValueError):self.j.status(p,a)

    def test_recheck_revocation_and_changed_identity_before_claim(self):
        a=self.submit()
        with self.assertRaises(ValueError):self.claim(a,grant=replace(GRANT,operations=frozenset({'file_read'})))
        with self.assertRaises(ValueError):self.j.claim(OWNER,a,NOW,replace(BIND,identity_sha256='d'*64),GRANT,NOW)
        self.assertEqual(self.j.status(OWNER,a)['state'],'QUEUED')

    def test_claim_race_rollback_and_independent_resources(self):
        ids=[self.submit(i) for i in range(1,5)]
        barrier=threading.Barrier(4)
        def claim(oid):barrier.wait();return QueueJournal(self.path).claim(OWNER,oid,NOW+1,BIND,GRANT,NOW)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:values=list(pool.map(claim,ids))
        self.assertEqual(sum(v is not None for v in values),1)
        independent=self.submit(5,path=r'C:\fixture\b');self.assertEqual(self.claim(independent),1)

    def test_shared_claim_blocks_across_devices(self):
        s=(Claim('host:servo','shared','storage'),)
        a=self.submit(1,shared=s);b=self.submit(2,device='pc2',shared=s)
        self.assertEqual(self.claim(a),1);self.assertIsNone(self.claim(b,'pc2'))

    def test_failed_claim_transaction_leaves_neither_state_nor_partial_claim(self):
        a=self.submit()
        with closing(sqlite3.connect(self.path)) as c:
            c.execute("CREATE TRIGGER fail_claim BEFORE INSERT ON v2_claims BEGIN SELECT RAISE(ABORT,'injected'); END")
        with self.assertRaises(sqlite3.IntegrityError):self.claim(a)
        self.assertEqual(self.j.status(OWNER,a)['state'],'QUEUED')
        with closing(sqlite3.connect(self.path)) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM v2_claims').fetchone()[0],0)
            c.execute('DROP TRIGGER fail_claim')
        self.assertEqual(self.claim(a),1)

    def test_expired_worker_epoch_cannot_change_unknown_or_complete(self):
        a=self.submit();self.claim(a)
        with self.assertRaises(ValueError):self.j.transition(OWNER,a,2,'RUNNING')
        self.j.transition(OWNER,a,1,'UNKNOWN',{'disconnect':'fixture'})
        for state in ('RUNNING','COMPLETED','CANCELLED'):
            with self.assertRaises(ValueError):self.j.transition(OWNER,a,1,state)

    def test_code_only_unknown_keeps_claim_after_restart_and_expiry(self):
        a=self.submit();epoch=self.claim(a);self.j.transition(OWNER,a,epoch,'RUNNING')
        self.j.record_transport_result(OWNER,a,epoch,{'ok':False,'code':'outcome_unknown'})
        j=QueueJournal(self.path);self.assertEqual(j.status(OWNER,a)['state'],'UNKNOWN')
        b=self.submit(2);self.assertIsNone(j.claim(OWNER,b,NOW-1,BIND,GRANT,NOW))
        with self.assertRaises(ValueError):self.claim(a)

    def receipt(self,oid,stage='ACCEPTED',**extra):
        r=self.j.status(OWNER,oid)
        return {**{'request_id':r['request_id'],'spec_hash':r['spec_sha256'],'device':'pc','stage':stage,
                   'session':'session-1','boot':'boot-1','sequence':{'ACCEPTED':1,'STARTED':2,'FINISHED':3}[stage],
                   'result_hash':'f'*64},**extra}

    def test_receipt_order_identity_session_digest_and_no_release_on_finished(self):
        a=self.submit();self.claim(a);e=ExecutorBinding('owner','pc','a'*64,'session-1','boot-1')
        with self.assertRaises(ValueError):self.j.receipt(OWNER,a,e,self.receipt(a,'FINISHED'))
        body=self.receipt(a);self.j.receipt(OWNER,a,e,body);self.j.receipt(OWNER,a,e,body)
        for binding,changed in ((replace(e,identity_sha256='e'*64),{}),(e,{'session':'other'}),(e,{'result_hash':'x'})):
            with self.assertRaises(ValueError):self.j.receipt(OWNER,a,binding,self.receipt(a,'STARTED',**changed))
        self.j.receipt(OWNER,a,e,self.receipt(a,'STARTED'))
        self.j.receipt(OWNER,a,e,self.receipt(a,'FINISHED'))
        self.assertIsNone(self.claim(self.submit(2)))
        with self.assertRaises(ValueError):self.j.transition(OWNER,a,1,'COMPLETED')

    def test_status_does_not_request_database_writer_lock(self):
        a=self.submit()
        with closing(sqlite3.connect(self.path,timeout=.1)) as c:
            c.execute('BEGIN IMMEDIATE')
            self.assertEqual(self.j.status(OWNER,a)['state'],'QUEUED')
            c.rollback()
    def test_no_legacy_execution_or_import_surface_exists(self):
        for name in ('submit','import_legacy','recovery_wake','event'):
            self.assertFalse(hasattr(self.j,name),name)
        self.assertEqual(QueueJournal.__mro__,(QueueJournal,object))
