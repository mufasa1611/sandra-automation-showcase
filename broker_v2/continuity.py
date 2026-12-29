"""Routing observations on one journal; no network client or second writer.

Historical route identifiers remain data. A consumed/NOT_SENT route never grants
an automatic replacement mutation. Only the canonical journal owns claims.
"""
import secrets

from .contract import canonical

ROUTES=('meshcentral','pinned_ssh')
ENDPOINT_ROUTE='resident_endpoint_v1'

def _availability(value):
    if (not isinstance(value,dict) or set(value) not in (set(ROUTES),set(ROUTES)|{ENDPOINT_ROUTE})
            or any(type(v) is not bool for v in value.values())):
        raise ValueError('Exact bounded route availability required')
    if value.get(ENDPOINT_ROUTE) and any(value.get(k) for k in ROUTES):
        raise ValueError('Resident route cannot have alternate effect routes')
    return (ENDPOINT_ROUTE,)+ROUTES

def select_route(journal, principal, oid, epoch, availability):
    """Initial route only; historical unsent routes never grant fallback."""
    names = _availability(availability)
    if type(epoch) is not int:
        raise ValueError('Exact bounded route availability required')
    with journal.tx() as c:
        r = journal._scoped_row(c, principal, oid, origin=True)
        held = c.execute('SELECT fencing_epoch FROM v2_claims WHERE operation_id=?', (oid,)).fetchone()
        if r['state'] != 'CLAIMED' or r['fencing_epoch'] != epoch or (not held) or (held['fencing_epoch'] != epoch):
            raise ValueError('One owned claimed operation required')
        previous = c.execute('SELECT * FROM v2_route_attempts WHERE operation_id=? ORDER BY generation', (oid,)).fetchall()
        if previous:
            if len(previous) != 1 or previous[0]['generation'] != 1 or previous[0]['status'] != 'RESERVED':
                raise ValueError('Prior route consumed; no fallback or automatic retry')
            return dict(previous[0])
        route = next((name for name in names if availability.get(name)), None)
        if route is None:
            return {'operation_id': oid, 'status': 'NO_ROUTE', 'dispatch': False}
        nonce = secrets.token_hex(16)
        c.execute("INSERT INTO v2_route_attempts VALUES (?,1,?,?,?,'RESERVED','selected_by_registered_health')", (oid, route, nonce, epoch))
        return {'operation_id': oid, 'generation': 1, 'route': route, 'nonce': nonce, 'epoch': epoch, 'status': 'RESERVED'}

def prepare_send(journal, principal, oid, nonce):
    """Consume only the exact first route, including after schema5 restore."""
    with journal.tx() as c:
        r, route = journal._route_row(c, principal, oid, nonce)
        held = c.execute('SELECT fencing_epoch FROM v2_claims WHERE operation_id=?', (oid,)).fetchone()
        previous = c.execute('SELECT generation,status FROM v2_route_attempts WHERE operation_id=?', (oid,)).fetchall()
        if r['state'] != 'CLAIMED' or route['status'] != 'RESERVED' or route['generation'] != 1 or (not held) or (held['fencing_epoch'] != r['fencing_epoch']) or (len(previous) != 1) or any((value['status'] == 'NOT_SENT' for value in previous)):
            raise ValueError('Send consumed or historical fallback forbidden')
        c.execute("UPDATE v2_route_attempts SET status='DISPATCHING' WHERE nonce=?", (nonce,))
        c.execute("UPDATE v2_operations SET state='RUNNING' WHERE id=?", (oid,))
        c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,'CLAIMED','RUNNING',?)", (oid, canonical({'route': route['route'], 'generation': route['generation']})))
        return {'operation_id': oid, 'request_id': r['request_id'], 'spec_sha256': r['spec_hash'], 'device_id': r['device'], 'fencing_epoch': r['fencing_epoch'], 'route': route['route'], 'generation': 1}

def prove_not_sent(journal, principal, oid, nonce, reason):
    """Host-proven pre-send failure is terminal, never fallback or retry."""
    if not isinstance(reason, str) or not 8 <= len(reason) <= 300:
        raise ValueError('Bounded pre-send failure reason required')
    with journal.tx() as c:
        r, route = journal._route_row(c, principal, oid, nonce)
        if r['state'] == 'NOT_SENT' and route['status'] == 'NOT_SENT':
            return 'NOT_SENT'
        held = c.execute('SELECT fencing_epoch FROM v2_claims WHERE operation_id=?', (oid,)).fetchone()
        if r['state'] != 'CLAIMED' or route['status'] != 'RESERVED' or (not held) or (held['fencing_epoch'] != r['fencing_epoch']):
            raise ValueError('Cannot prove non-execution after send preparation')
        if c.execute('SELECT 1 FROM v2_receipts WHERE operation_id=?', (oid,)).fetchone():
            raise ValueError('Execution receipt contradicts pre-send classification')
        others = c.execute('SELECT epoch,status FROM v2_route_attempts WHERE operation_id=? AND nonce<>?', (oid, nonce)).fetchall()
        if any((value['epoch'] != r['fencing_epoch'] or value['status'] != 'NOT_SENT' for value in others)):
            raise ValueError('Another route may have executed')
        c.execute("UPDATE v2_route_attempts SET status='NOT_SENT',reason=? WHERE nonce=?", (reason, nonce))
        c.execute("UPDATE v2_operations SET state='NOT_SENT' WHERE id=?", (oid,))
        c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,'CLAIMED','NOT_SENT',?)", (oid, canonical({'reason': reason, 'route': route['route'], 'generation': route['generation'], 'automatic_replay': False})))
        journal._checkpoint('not_sent_recorded')
        c.execute('DELETE FROM v2_claims WHERE operation_id=? AND fencing_epoch=?', (oid, r['fencing_epoch']))
        journal._checkpoint('not_sent_claim_released')
        key = (principal.owner, principal.client, oid, r['fencing_epoch'])
    with journal._attempt_guard:
        journal._fresh_claims.discard(key)
    return 'NOT_SENT'

def observe_transport(journal, principal, oid, nonce, outcome):
    if outcome not in {'routed', 'reply_received', 'disconnected'}:
        raise ValueError('Typed transport observation required')
    with journal.tx() as c:
        r, route = journal._route_row(c, principal, oid, nonce)
        if route['status'] not in {'DISPATCHING', 'ROUTED'} or r['state'] != 'RUNNING':
            raise ValueError('No active matching send')
        if outcome == 'routed':
            c.execute("UPDATE v2_route_attempts SET status='ROUTED' WHERE nonce=?", (nonce,))
            return {'state': 'RUNNING', 'verified': False}
        state = 'UNKNOWN' if outcome == 'disconnected' else 'VERIFYING'
        c.execute('UPDATE v2_operations SET state=? WHERE id=?', (state, oid))
        c.execute('UPDATE v2_route_attempts SET status=? WHERE nonce=?', ('UNCERTAIN' if state == 'UNKNOWN' else 'REPLIED', nonce))
        c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,'RUNNING',?,?)", (oid, state, canonical({'route': route['route'], 'observation': outcome})))
        return {'state': state, 'verified': False}

def recovery_read_route(journal, principal, oid, availability):
    if not isinstance(availability, dict) or set(availability) != set(ROUTES) or any((type(v) is not bool for v in availability.values())):
        raise ValueError('Exact health required')
    journal.status(principal, oid)
    route = next((route for route in ROUTES if availability[route]), None)
    return {'route': route, 'allowed': 'receipt_lookup_or_read_only_probe' if route else 'wait_with_durable_state', 'write_retry_allowed': False}

def unsettled_routes(journal, principal, oid):
    journal.status(principal, oid)
    with journal.tx() as c:
        r = journal._scoped_row(c, principal, oid)
        pending = c.execute("SELECT * FROM v2_route_attempts WHERE operation_id=? AND status IN ('DISPATCHING','ROUTED')", (oid,)).fetchall()
        if pending and r['state'] == 'RUNNING':
            c.execute("UPDATE v2_operations SET state='UNKNOWN' WHERE id=?", (oid,))
            c.execute("UPDATE v2_route_attempts SET status='UNCERTAIN',reason='restart_receipt_review_required' WHERE operation_id=? AND status IN ('DISPATCHING','ROUTED')", (oid,))
            c.execute("INSERT INTO v2_transitions(operation_id,old,new,evidence) VALUES (?,'RUNNING','UNKNOWN',?)", (oid, canonical({'reason': 'restart with consumed send permission'})))
        return len(pending)

