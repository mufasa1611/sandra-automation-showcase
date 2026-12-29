"""Single canonical QueueJournal: scoped admission, receipts and attempt ends.

This class has no historical broker inheritance, device provider or dispatcher.
Old databases require explicit offline-copy migration; no model call can finish
an attempt or establish execution authority.
"""
from concurrent.futures import Future
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import threading

from ..schema import SCHEMA_VERSION, BASE_TABLES, initialize, validate_current
from ..contract import (Principal, ExecutorBinding, Claim, canonical, sha, hex_value,
                       claims_conflict, operation_claims, validate_request, normalize_outcome)
from ..verification import ProbeBinding, begin_probe, finalize_verified
from .. import continuity
from .. import external_stop

PENDING=('QUEUED','CLAIMED','RUNNING','VERIFYING','UNKNOWN','REVIEW_REQUIRED')

PENDING_SQL=','.join("'"+x+"'" for x in PENDING)

CAPACITY_SQL="(o.state IN ('QUEUED','CLAIMED','RUNNING','VERIFYING') OR o.id IN (SELECT operation_id FROM v2_claims))"

@dataclass(frozen=True)
class QueueLimits:
    total: int=128
    owner: int=64
    client: int=32
    device: int=64

    def validate(self):
        for value in self.__dict__.values():
            if type(value) is not int or not 1<=value<=4096:
                raise ValueError('Queue limits must be exact bounded integers')
        if any(value>self.total for value in (self.owner,self.client,self.device)):
            raise ValueError('Scoped quota cannot exceed total quota')

class QueueFull(Exception):
    """Not admitted; reuse the same request ID when capacity is available."""

class IntakePaused(Exception):
    """Not admitted; explicit host resume is required."""

STATES = {'QUEUED': {'CLAIMED', 'CANCELLED'},
          'CLAIMED': {'RUNNING', 'UNKNOWN'},
          'RUNNING': {'VERIFYING', 'UNKNOWN'},
          'VERIFYING': {'COMPLETED', 'UNKNOWN', 'FAILED'},
          'UNKNOWN': {'REVIEW_REQUIRED', 'RECONCILED'},
          'REVIEW_REQUIRED': {'RECONCILED'},
          'COMPLETED': set(), 'FAILED': set(), 'CANCELLED': set(), 'RECONCILED': set()}
STATES['NOT_SENT'] = set()

class QueueJournal:
    def __init__(self,path,limits=QueueLimits(),*,evidence_checker=None):
        if not isinstance(limits,QueueLimits):raise ValueError('Typed host limits required')
        if evidence_checker is not None and not callable(evidence_checker):
            raise ValueError('Host pure evidence checker required')
        limits.validate();self.path=str(path);self.limits=limits;self.evidence_checker=evidence_checker
        self._attempt_guard=threading.Lock();self._fresh_claims=set();self._attempt_futures={}
        if not os.path.lexists(self.path):
            fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os, 'O_NOFOLLOW', 0),0o600)
            os.close(fd)
        with self.tx() as c:
            tables=c.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall()
            policy=canonical(limits.__dict__)
            if not tables:
                initialize(c,policy)
                c.execute('INSERT INTO v2_meta VALUES (?)',(SCHEMA_VERSION,))
            else:
                validate_current(c,policy)

    @classmethod
    def upgrade_offline_copy(cls,path,*,expected_version,limits=QueueLimits(),evidence_checker=None):
        """Explicitly migrate a caller-owned private restored copy, never live.

        The caller must establish isolation and retain the original snapshot.
        File guards/exclusive SQLite locking do not fence an unrelated server.
        No old operation, receipt, route or claim is reclassified or imported.
        """
        if type(expected_version) is not int or expected_version not in (4,5):
            raise ValueError('An exact reviewed offline source version 4 or 5 is required')
        if not isinstance(limits,QueueLimits):raise ValueError('Typed host limits required')
        limits.validate()
        candidate=Path(path)
        if (not candidate.is_absolute() or '..' in candidate.parts or candidate.resolve(strict=True)!=candidate
                or any(candidate==root or root in candidate.parents for root in (Path('/opt'),Path('/etc'),Path('/var/lib')))):
            raise ValueError('An isolated absolute offline-copy path is required')
        meta=candidate.lstat();parent=candidate.parent.stat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or meta.st_uid!=os.geteuid()
                or stat.S_IMODE(meta.st_mode)!=0o600 or parent.st_uid!=os.geteuid()
                or stat.S_IMODE(parent.st_mode)!=0o700):
            raise ValueError('Offline copy and directory must be private and caller-owned')
        with closing(sqlite3.connect(candidate.as_uri()+'?mode=rw',uri=True,timeout=0)) as c:
            c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA synchronous=FULL')
            c.execute('BEGIN EXCLUSIVE')
            try:
                current=c.execute('SELECT version FROM v2_meta').fetchall()
                tables=frozenset(row[0] for row in c.execute("SELECT name FROM sqlite_schema WHERE type='table'"))
                if current!=[(expected_version,)] or not BASE_TABLES<=tables:
                    raise ValueError('Offline source schema differs from the reviewed copy')
                initialize(c,canonical(limits.__dict__))
                c.execute('UPDATE v2_meta SET version=?',(SCHEMA_VERSION,))
                c.commit()
            except BaseException:
                c.rollback();raise
        return cls(candidate,limits,evidence_checker=evidence_checker)

    def status(self,principal,oid):
        with closing(sqlite3.connect('file:'+self.path+'?mode=ro',uri=True,timeout=30)) as c:
            r=self._scoped_row(c,principal,oid)
            value={'operation_id':r['id'],'owner_id':r['owner'],'origin_client':r['client'],
                   'request_id':r['request_id'],'device_id':r['device'],'spec_sha256':r['spec_hash'],
                   'state':r['state'],'fencing_epoch':r['fencing_epoch']}
            end=c.execute('SELECT epoch,outcome FROM v2_attempt_ends WHERE operation_id=?',(oid,)).fetchone()
            if end and end[0]==value['fencing_epoch']:
                value.update(local_attempt_ended=True,automatic_replay=False,
                             completion_verified=value['state']=='COMPLETED')
            barrier=external_stop.recorded(c,oid,value['fencing_epoch'])
            if barrier:
                value.update(external_stop_verified=True,external_stop_evidence_sha256=barrier['evidence_sha256'],
                             local_attempt_ended=bool(end and end[0]==value['fencing_epoch']),
                             automatic_replay=False,completion_verified=False)
            if value['state'] == 'UNKNOWN' and r['client'] == principal.client:
                from ..operation_diagnostics import unknown_diagnostic
                value['diagnostic'] = unknown_diagnostic(c, oid)
            if value['state']=='NOT_SENT':
                route=c.execute("SELECT reason FROM v2_route_attempts WHERE operation_id=? AND status='NOT_SENT' ORDER BY generation DESC LIMIT 1",(oid,)).fetchone()
                value.update(cause=route[0] if route else 'host_proven_not_sent',automatic_replay=False,
                             completion_verified=False)
            return value

    def active_original(self, principal, oid):
        """Live original-client claim and frozen request, not historical recovery."""
        with closing(sqlite3.connect('file:'+self.path+'?mode=ro',uri=True,timeout=30)) as c:
            row = self._scoped_row(c, principal, oid, origin=True)
            claim = c.execute('SELECT fencing_epoch FROM v2_claims WHERE operation_id=?',
                              (oid,)).fetchone()
            if (row['state'] not in {'CLAIMED', 'RUNNING', 'VERIFYING'}
                    or claim is None or claim[0] != row['fencing_epoch']):
                raise ValueError('No active original claim for control')
            bound = c.execute('SELECT request_json FROM v2_request_bindings WHERE operation_id=?',
                              (oid,)).fetchone()
            if bound is None:
                raise ValueError('Original request binding unavailable')
            request = json.loads(bound[0])
            if (request.get('owner_id') != principal.owner
                    or request.get('client_id') != principal.client
                    or request.get('device_id') != row['device']
                    or request.get('request_id') != row['request_id']
                    or sha(request) != row['spec_hash']):
                raise ValueError('Original request metadata mismatch')
            epoch = row['fencing_epoch']
        with self._attempt_guard:
            # The scheduler consumes _fresh_claims when it registers the exact
            # Future, before allowing that worker to enter the device driver.
            # Only that still-live local attempt can authorize resident control;
            # an unregistered claim or a completed/orphan Future cannot.
            future = self._attempt_futures.get((principal.owner, principal.client, oid, epoch))
            if future is None or future.done():
                raise ValueError('Orphan/historical claim cannot authorize stop')
        return {'request': request, 'epoch': epoch, 'operation_id': oid}

    def prepare_external_stop(self,principal,oid,epoch,*,now):
        """Read-only exact snapshot for an explicitly reviewed host recovery."""
        return external_stop.prepare(self,principal,oid,epoch,now=now)

    def record_external_stop(self,principal,oid,epoch,snapshot,evidence,*,now,verifier=None):
        """Host-only opt-in; no default verifier, replay, or effect reconciliation."""
        return external_stop.record(self,principal,oid,epoch,snapshot,evidence,now=now,verifier=verifier)

    def begin_probe(self,principal,oid,epoch,probe,now):
        return begin_probe(self,principal,oid,epoch,probe,now)

    def finalize_verified(self,principal,oid,epoch,probe,proof,execution_result,now,*,rejected=False):
        result=finalize_verified(self,principal,oid,epoch,probe,proof,execution_result,now,rejected=rejected)
        if result['state'] in {'COMPLETED','FAILED'}:
            key=self._attempt_key(principal,oid,epoch)
            with self._attempt_guard:self._fresh_claims.discard(key)
        return result

    def select_route(self,principal,oid,epoch,availability):
        return continuity.select_route(self,principal,oid,epoch,availability)

    def prepare_send(self,principal,oid,nonce):
        return continuity.prepare_send(self,principal,oid,nonce)

    def prove_not_sent(self,principal,oid,nonce,reason):
        return continuity.prove_not_sent(self,principal,oid,nonce,reason)

    def observe_transport(self,principal,oid,nonce,outcome):
        return continuity.observe_transport(self,principal,oid,nonce,outcome)

    def recovery_read_route(self,principal,oid,availability):
        return continuity.recovery_read_route(self,principal,oid,availability)

    def unsettled_routes(self,principal,oid):
        return continuity.unsettled_routes(self,principal,oid)

    @contextmanager
    def tx(self):
        c = sqlite3.connect(self.path, timeout=30)
        try:
            c.execute('PRAGMA busy_timeout=30000')
            c.execute('PRAGMA foreign_keys=ON')
            c.execute('PRAGMA synchronous=FULL')
            c.execute('BEGIN IMMEDIATE')
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    @staticmethod
    def _row(c, owner, oid):
        c.row_factory = sqlite3.Row
        r = c.execute('SELECT * FROM v2_operations WHERE id=? AND owner=?', (oid, owner)).fetchone()
        if not r:
            raise ValueError('Operation not owned by authenticated caller')
        return r

    @staticmethod
    def _owner(principal):
        if not isinstance(principal,Principal):raise ValueError('Verified adapter principal required')
        principal.validate();return principal.owner

    def receipt(self,principal,oid,executor,body):
        owner=self._owner(principal)
        if not isinstance(executor,ExecutorBinding) or executor.owner!=owner or executor.device not in principal.devices:
            raise ValueError('Authenticated scoped executor context required')
        if (not isinstance(body,dict) or set(body)!={'request_id','spec_hash','device','stage','session','boot','sequence','result_hash'}
                or not isinstance(body['stage'],str) or body['stage'] not in {'ACCEPTED','STARTED','FINISHED'}
                or type(body['sequence']) is not int or body['sequence']!={'ACCEPTED':1,'STARTED':2,'FINISHED':3}[body['stage']]
                or not all(isinstance(body[k],str) and 1<=len(body[k])<=128 for k in ('session','boot'))):
            raise ValueError('Ordered bounded receipt required')
        hex_value(body['result_hash'])
        with self.tx() as c:
            r=self._row(c,owner,oid)
            b=c.execute('SELECT identity_sha256 FROM v2_request_bindings WHERE operation_id=?',(oid,)).fetchone()
            if not b or r['state'] not in {'CLAIMED','RUNNING','VERIFYING','UNKNOWN','REVIEW_REQUIRED'}:
                raise ValueError('No dispatched typed operation')
            if (body['device']!=executor.device or executor.device!=r['device']
                    or executor.identity_sha256!=b['identity_sha256'] or body['session']!=executor.session or body['boot']!=executor.boot
                    or body['request_id']!=r['request_id'] or body['spec_hash']!=r['spec_hash']):
                raise ValueError('Receipt target/spec mismatch')
            old=c.execute('SELECT digest FROM v2_receipts WHERE operation_id=? AND stage=?',(oid,body['stage'])).fetchone()
            h=sha(body)
            if old:
                if old['digest']!=h:raise ValueError('Contradictory receipt')
                return h
            previous=c.execute('SELECT body FROM v2_receipts WHERE operation_id=? ORDER BY stage',(oid,)).fetchall()
            if len(previous)!=body['sequence']-1:raise ValueError('Missing preceding receipt')
            for p in previous:
                v=json.loads(p['body'])
                if (v['session'],v['boot'])!=(body['session'],body['boot']):raise ValueError('Session/boot changed within one receipt chain')
            c.execute('INSERT INTO v2_receipts VALUES (?,?,?,?)',(oid,body['stage'],canonical(body),h))
            return h

    def record_transport_result(self,principal,oid,epoch,result):
        normalized=normalize_outcome(result)
        self.transition(principal,oid,epoch,normalized['state'],{'transport_outcome':normalized['outcome']})
        return normalized

    def _checkpoint(self,stage):
        """Test subclass hook; never controlled by a request or transport."""

    def _scoped_row(self,c,principal,oid,origin=False):
        r=self._row(c,self._owner(principal),oid)
        if r['device'] not in principal.devices or origin and r['client']!=principal.client:
            raise ValueError('Operation outside caller device/client mutation scope')
        return r

    def transition(self,principal,oid,epoch,state,evidence=None):
        # Fix draft2's same-owner, out-of-device-scope mutation gap. This check
        # and the update share one transaction rather than a read/check gap.
        if type(epoch) is not int or epoch<1 or not isinstance(state,str):raise ValueError('Invalid transition')
        if evidence is not None and (not isinstance(evidence,dict) or len(canonical(evidence).encode())>16384):raise ValueError('Bounded evidence required')
        with self.tx() as c:
            r=self._scoped_row(c,principal,oid,origin=True)
            if r['fencing_epoch']!=epoch or state not in STATES.get(r['state'],set()):raise ValueError('Stale or illegal transition')
            if state in {'COMPLETED','FAILED','RECONCILED'}:raise ValueError('Use independently verified completion; unknown reconciliation remains separate')
            c.execute('UPDATE v2_operations SET state=? WHERE id=?',(state,oid))
            c.execute('INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,?,?,?)',(oid,r['state'],state,canonical(evidence or {})))

    def _probe_context(self,c,principal,oid,epoch,probe):
        r=self._scoped_row(c,principal,oid)
        b=c.execute('SELECT * FROM v2_request_bindings WHERE operation_id=?',(oid,)).fetchone()
        if (not b or type(epoch) is not int or epoch!=r['fencing_epoch']
                or not isinstance(probe,ProbeBinding) or probe.owner!=r['owner'] or probe.device!=r['device']
                or probe.identity_sha256!=b['identity_sha256'] or probe.role!='read_only_device_probe'
                or not isinstance(probe.verifier_id,str) or not 1<=len(probe.verifier_id)<=128):
            raise ValueError('Typed operation and trusted probe identity required')
        return r,b

    def _route_row(self,c,principal,oid,nonce):
        operation=self._scoped_row(c,principal,oid,origin=True)
        route=c.execute('SELECT * FROM v2_route_attempts WHERE operation_id=? AND nonce=?',(oid,nonce)).fetchone()
        if not route or route['epoch']!=operation['fencing_epoch']:raise ValueError('Wrong route attempt/epoch')
        return operation,route

    def lookup(self,principal,request_id):
        with closing(sqlite3.connect('file:'+self.path+'?mode=ro',uri=True,timeout=30)) as c:
            row=c.execute('SELECT id FROM v2_operations WHERE owner=? AND request_id=?',(self._owner(principal),request_id)).fetchone()
            if row is None:raise ValueError('No authorized request')
            return self.status(principal,row[0])

    def inspect(self,principal,oid,kind,after=0,limit=100):
        with closing(sqlite3.connect('file:'+self.path+'?mode=ro',uri=True,timeout=30)) as c:
            r=self._scoped_row(c,principal,oid)
            if kind=='events':
                rows=c.execute('SELECT seq,old,new FROM v2_transitions WHERE operation_id=? AND seq>? ORDER BY seq LIMIT ?',
                               (oid,after,limit+1)).fetchall()
                items=[{'sequence':x['seq'],'old':x['old'],'new':x['new']} for x in rows[:limit]]
                return {'items':items,'has_more':len(rows)>limit,'next_after':items[-1]['sequence'] if items else after}
            rows=c.execute("SELECT stage,digest FROM v2_receipts WHERE operation_id=? ORDER BY CASE stage WHEN 'ACCEPTED' THEN 1 WHEN 'STARTED' THEN 2 ELSE 3 END",(oid,)).fetchall()
            return {'items':[{'stage':x['stage'],'sha256':x['digest']} for x in rows],
                    'state':r['state'],'completion_verified':r['state']=='COMPLETED'}

    def cancel_queued(self,principal,oid):
        with self.tx() as c:
            r=self._scoped_row(c,principal,oid,origin=True)
            if r['state']=='CANCELLED':return 'CANCELLED'
            held=c.execute('SELECT 1 FROM v2_claims WHERE operation_id=?',(oid,)).fetchone()
            if r['state']!='QUEUED' or held:raise ValueError('Only unclaimed queued operation can be cancelled')
            c.execute("UPDATE v2_operations SET state='CANCELLED' WHERE id=?",(oid,))
            c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,'QUEUED','CANCELLED',?)",
                      (oid,canonical({'reason':'origin_client_cancel_before_claim'})))
            audit=getattr(self,'failure_retirement',None)
            if audit:audit.record_never_started(c,oid,'origin_client_cancel_before_claim')
            return 'CANCELLED'

    def control(self):
        with closing(sqlite3.connect('file:'+self.path+'?mode=ro',uri=True,timeout=30)) as c:
            mode,revision=c.execute('SELECT mode,revision FROM v2_queue_control WHERE singleton=1').fetchone()
            return {'mode':mode,'revision':revision}

    def set_intake(self,mode,expected_revision,reason):
        if mode not in ('OPEN','PAUSED') or type(expected_revision) is not int or expected_revision<1:
            raise ValueError('Exact control revision and mode required')
        if reason not in {'host_drain','host_resume','host_maintenance','desktop_runtime_shutdown','automatic_clean_runtime_restart'}:
            raise ValueError('Typed host control reason required')
        with self.tx() as c:
            previous=c.execute('SELECT mode,revision FROM v2_queue_control WHERE singleton=1').fetchone()
            if previous[1]!=expected_revision:raise ValueError('Stale host control revision')
            if previous[0]==mode:return {'mode':mode,'revision':expected_revision}
            revision=expected_revision+1
            c.execute('UPDATE v2_queue_control SET mode=?,revision=? WHERE singleton=1',(mode,revision))
            c.execute('INSERT INTO v2_queue_control_events VALUES (?,?,?)',(revision,mode,reason))
            return {'mode':mode,'revision':revision}

    def expire_unclaimed(self,now):
        """Expire only never-claimed requests, never an elapsed effect lease."""
        if type(now) not in (int,float) or not math.isfinite(now):raise ValueError('Finite host clock required')
        with self.tx() as c:
            rows=c.execute('''SELECT o.id,b.request_json FROM v2_operations o
                JOIN v2_request_bindings b ON o.id=b.operation_id
                WHERE o.state='QUEUED' AND o.fencing_epoch=0
                AND NOT EXISTS (SELECT 1 FROM v2_claims WHERE operation_id=o.id)''').fetchall()
            count=0
            for oid,encoded in rows:
                expires=datetime.strptime(json.loads(encoded)['expires_at_utc'],'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc).timestamp()
                if expires>now:continue
                c.execute("UPDATE v2_operations SET state='CANCELLED' WHERE id=?",(oid,))
                c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,'QUEUED','CANCELLED',?)",
                          (oid,canonical({'reason':'expired_before_any_claim','host_observed_epoch':now})))
                audit=getattr(self,'failure_retirement',None)
                if audit:audit.record_never_started(c,oid,'expired_before_any_claim')
                count+=1
            return count

    def submit_verified(self,request,principal,binding,authorization,now,shared=()):
        normalized,h=validate_request(request,principal,binding,authorization,now)
        claims=operation_claims(binding.device,normalized['operation'],normalized['arguments'],shared)
        encoded=canonical([r.__dict__ for r in claims])
        with self.tx() as c:
            # Resolve the original ID before capacity/control checks: a lost
            # response remains recoverable even while full or administratively paused.
            old=c.execute('SELECT o.id,o.spec_hash,b.resource_json FROM v2_operations o LEFT JOIN v2_request_bindings b ON b.operation_id=o.id WHERE o.owner=? AND o.request_id=?',
                          (principal.owner,normalized['request_id'])).fetchone()
            if old:
                if old[1:]!=(h,encoded):raise ValueError('Request ID/spec/resource conflict')
                return old[0]
            if c.execute('SELECT mode FROM v2_queue_control WHERE singleton=1').fetchone()[0]!='OPEN':raise IntakePaused()
            counts=c.execute('SELECT count(*),coalesce(sum(owner=?),0),coalesce(sum(owner=? AND client=?),0),coalesce(sum(device=?),0) FROM v2_operations o WHERE '+CAPACITY_SQL,
                             (principal.owner,principal.owner,principal.client,binding.device)).fetchone()
            if any(n>=bound for n,bound in zip(counts,(self.limits.total,self.limits.owner,self.limits.client,self.limits.device))):raise QueueFull()
            oid=c.execute("INSERT INTO v2_operations(owner,client,request_id,device,spec_hash,state,resources) VALUES (?,?,?,?,?,'QUEUED',?)",
                          (principal.owner,principal.client,normalized['request_id'],binding.device,h,'[]')).lastrowid
            c.execute('INSERT INTO v2_request_bindings VALUES (?,?,?,?,?)',(oid,canonical(normalized),binding.identity_sha256,authorization.policy_sha256,encoded))
            c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,NULL,'QUEUED',?)",(oid,canonical({'client':principal.client,'spec_sha256':h})))
            return oid

    def claim(self,principal,oid,lease_until,binding,authorization,now):
        owner=self._owner(principal)
        if type(lease_until) not in (int,float) or not math.isfinite(lease_until):raise ValueError('Finite lease required')
        with self.tx() as c:
            r=self._row(c,owner,oid)
            b=c.execute('SELECT * FROM v2_request_bindings WHERE operation_id=?',(oid,)).fetchone()
            if not b:raise ValueError('No typed request binding')
            _,h=validate_request(json.loads(b['request_json']),principal,binding,authorization,now)
            if h!=r['spec_hash'] or r['state']!='QUEUED':raise ValueError('Consumed or changed request')
            if c.execute('SELECT mode FROM v2_queue_control WHERE singleton=1').fetchone()[0]!='OPEN':return None
            mine=tuple(Claim(**x) for x in json.loads(b['resource_json']))
            # Earlier QUEUED conflicts also form a barrier. Otherwise small
            # younger work can starve an older tree/global-resource request.
            previous=c.execute('''SELECT o.id,o.device,b.resource_json FROM v2_operations o
                LEFT JOIN v2_request_bindings b ON b.operation_id=o.id
                WHERE o.id IN (SELECT operation_id FROM v2_claims) OR (o.state='QUEUED' AND o.id<?)''',(oid,)).fetchall()
            for p in previous:
                held=(tuple(Claim(**x) for x in json.loads(p['resource_json'])) if p['resource_json']
                      else (Claim('device:'+p['device'],'global','*'),))
                if claims_conflict(mine,held):return None
            epoch=r['fencing_epoch']+1
            c.execute("UPDATE v2_operations SET state='CLAIMED',fencing_epoch=?,lease=? WHERE id=?",(epoch,lease_until,oid))
            c.execute('INSERT INTO v2_claims VALUES (?,?)',(oid,epoch))
            c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,'QUEUED','CLAIMED',?)",(oid,canonical({'client':principal.client,'fencing_epoch':epoch})))
        # Registration can only attach to a claim created by this exact local
        # instance, never to an orphan adopted after a restart. No DB/network
        # operation runs while holding this small in-memory registry guard.
        with self._attempt_guard:self._fresh_claims.add((owner,principal.client,oid,epoch))
        return epoch

    @staticmethod
    def _attempt_key(principal,oid,epoch):
        QueueJournal._owner(principal)
        if type(oid) is not int or oid<1 or type(epoch) is not int or epoch<1:
            raise ValueError('Exact operation and attempt epoch required')
        return principal.owner,principal.client,oid,epoch

    def register_attempt_future(self,principal,oid,epoch,future):
        """Host coordinator only, immediately after claim + pool.submit.

        Never exposed through MCP. A Future is runtime ownership bookkeeping,
        not a device receipt, permission grant, or proof of UI success.
        """
        key=self._attempt_key(principal,oid,epoch)
        if not isinstance(future,Future):raise ValueError('Actual concurrent Future required')
        with self._attempt_guard:
            previous=self._attempt_futures.get(key)
            if previous is future:return
            if previous is not None or key not in self._fresh_claims or any(value is future for value in self._attempt_futures.values()):
                raise ValueError('No fresh owned claim or attempted Future rebind')
            self._fresh_claims.remove(key);self._attempt_futures[key]=future

    def forget_attempt_future(self,principal,oid,epoch,future):
        """Drop exception-path bookkeeping only; never release a DB claim."""
        key=self._attempt_key(principal,oid,epoch)
        with self._attempt_guard:
            self._fresh_claims.discard(key)
            if self._attempt_futures.get(key) is not future:return False
            del self._attempt_futures[key]
            return True

    @staticmethod
    def _attempt_end_result(row,replayed):
        return {'operation_id':row['operation_id'],'fencing_epoch':row['epoch'],
                'outcome':row['outcome'],'attempt_ended':True,
                'evidence_sha256':row['evidence_sha256'],'replayed':replayed,
                'automatic_replay':False,'completion_verified':row['outcome']=='COMPLETED'}

    def record_attempt_returned(self,principal,oid,epoch,future):
        """Record a normal return from this attempt's exact registered Future.

        The device effect may remain UNKNOWN; only the local attempt ended.
        Exceptions/cancellation/timeouts/orphans cannot enter this release path.
        A repeated call reads the original end record, never another dispatch.
        """
        key=self._attempt_key(principal,oid,epoch)
        if not isinstance(future,Future):raise ValueError('Actual concurrent Future required')
        with self._attempt_guard:registered=self._attempt_futures.get(key) is future
        with self.tx() as c:
            r=self._scoped_row(c,principal,oid,origin=True)
            if r['fencing_epoch']!=epoch:raise ValueError('Stale attempt completion')
            previous=c.execute('SELECT * FROM v2_attempt_ends WHERE operation_id=?',(oid,)).fetchone()
            if previous:
                if previous['epoch']!=epoch:raise ValueError('Conflicting attempt end')
                result=self._attempt_end_result(previous,True)
            else:
                if not registered or not future.done() or future.cancelled():
                    raise ValueError('Exact registered Future must have returned normally')
                if future.exception() is not None:
                    raise ValueError('Failed Future is not a completed attempt proof')
                if r['state'] not in {'UNKNOWN','REVIEW_REQUIRED','COMPLETED','FAILED','CANCELLED','NOT_SENT'}:
                    raise ValueError('Worker returned without a recorded outcome')
                held=c.execute('SELECT fencing_epoch FROM v2_claims WHERE operation_id=?',(oid,)).fetchone()
                if held and held['fencing_epoch']!=epoch:raise ValueError('Claim epoch conflict')
                if r['state'] in {'UNKNOWN','REVIEW_REQUIRED'} and not held:
                    raise ValueError('No matching uncertain claim to terminate')
                if r['state'] not in {'UNKNOWN','REVIEW_REQUIRED'} and held:
                    raise ValueError('Unexpected claim on a terminal outcome; recovery required')
                seq=c.execute('SELECT coalesce(max(seq),0) FROM v2_transitions WHERE operation_id=?',(oid,)).fetchone()[0]
                routes=c.execute('SELECT generation,route,nonce,epoch,status,reason FROM v2_route_attempts WHERE operation_id=? ORDER BY generation',(oid,)).fetchall()
                transitions=c.execute('SELECT seq,old,new,evidence FROM v2_transitions WHERE operation_id=? ORDER BY seq',(oid,)).fetchall()
                evidence=sha({'operation_id':oid,'epoch':epoch,'owner':r['owner'],'origin_client':r['client'],
                              'request_id':r['request_id'],'spec_sha256':r['spec_hash'],'outcome':r['state'],
                              'transitions':[tuple(value) for value in transitions],
                              'routes':[tuple(value) for value in routes]})
                c.execute("INSERT INTO v2_attempt_ends VALUES (?,?,?,'normal_owned_future_return',?,?)",(oid,epoch,r['state'],evidence,seq))
                self._checkpoint('attempt_end_written')
                if r['state'] in {'UNKNOWN','REVIEW_REQUIRED'}:
                    c.execute('DELETE FROM v2_claims WHERE operation_id=? AND fencing_epoch=?',(oid,epoch))
                    self._checkpoint('unknown_claim_released')
                result=self._attempt_end_result(c.execute('SELECT * FROM v2_attempt_ends WHERE operation_id=?',(oid,)).fetchone(),False)
        self.forget_attempt_future(principal,oid,epoch,future)
        return result


