"""Canonical schema6 definitions. Stored names and layouts remain unchanged.

Only explicit creation or an offline-copy migration writes schema. Runtime open
never upgrades an older database or imports another broker's history.
"""

SCHEMA_VERSION = 6

import re


def _table_names(statements):
    return frozenset(match.group(1) for statement in statements
                     if (match := re.match(r'CREATE TABLE IF NOT EXISTS\s+(\w+)', statement)))

SCHEMA = (
    'CREATE TABLE IF NOT EXISTS v2_meta(version INTEGER NOT NULL)',
    '''CREATE TABLE IF NOT EXISTS v2_operations(
       id INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT NOT NULL,client TEXT NOT NULL,
       request_id TEXT NOT NULL,device TEXT NOT NULL,spec_hash TEXT NOT NULL,
       state TEXT NOT NULL,resources TEXT NOT NULL,lease REAL,fencing_epoch INTEGER NOT NULL DEFAULT 0,
       UNIQUE(owner,request_id))''',
    '''CREATE TABLE IF NOT EXISTS v2_claims(
       operation_id INTEGER PRIMARY KEY REFERENCES v2_operations(id),fencing_epoch INTEGER NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS v2_transitions(
       seq INTEGER PRIMARY KEY,operation_id INTEGER REFERENCES v2_operations(id),
       old TEXT,new TEXT NOT NULL,evidence TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS v2_receipts(
       operation_id INTEGER REFERENCES v2_operations(id),stage TEXT,body TEXT NOT NULL,
       digest TEXT NOT NULL,PRIMARY KEY(operation_id,stage))''',
    '''CREATE TABLE IF NOT EXISTS v2_recovery(
       origin INTEGER PRIMARY KEY REFERENCES v2_operations(id),request_id TEXT NOT NULL,
       state TEXT NOT NULL,attempts INTEGER NOT NULL,limit_count INTEGER NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS v2_events(
       owner TEXT,event_id TEXT,type TEXT,body_hash TEXT NOT NULL,
       state TEXT NOT NULL,PRIMARY KEY(owner,event_id))''',
)

EXTRA_SCHEMA=(
    '''CREATE TABLE IF NOT EXISTS v2_request_bindings(
       operation_id INTEGER PRIMARY KEY REFERENCES v2_operations(id),
       request_json TEXT NOT NULL,identity_sha256 TEXT NOT NULL,policy_sha256 TEXT NOT NULL,
       resource_json TEXT NOT NULL)''',
    '''CREATE TABLE IF NOT EXISTS v2_legacy_bindings(
       operation_id INTEGER PRIMARY KEY REFERENCES v2_operations(id),
       legacy_id TEXT UNIQUE NOT NULL,source_sha256 TEXT NOT NULL)''',
)

VERIFICATION_SCHEMA=(
    '''CREATE TABLE IF NOT EXISTS v2_probe_challenges(
       nonce TEXT PRIMARY KEY,operation_id INTEGER NOT NULL REFERENCES v2_operations(id),
       epoch INTEGER NOT NULL,verifier TEXT NOT NULL,finished_hash TEXT NOT NULL,
       issued REAL NOT NULL,expires REAL NOT NULL,consumed INTEGER NOT NULL DEFAULT 0)''',
    '''CREATE TABLE IF NOT EXISTS v2_verifications(
       operation_id INTEGER PRIMARY KEY REFERENCES v2_operations(id),
       proof_hash TEXT NOT NULL,proof_json TEXT NOT NULL,decision TEXT NOT NULL,
       nonce TEXT NOT NULL REFERENCES v2_probe_challenges(nonce))''',
)

ROUTING_SCHEMA=(
    '''CREATE TABLE IF NOT EXISTS v2_route_attempts(
       operation_id INTEGER NOT NULL REFERENCES v2_operations(id),generation INTEGER NOT NULL,
       route TEXT NOT NULL,nonce TEXT UNIQUE NOT NULL,epoch INTEGER NOT NULL,
       status TEXT NOT NULL,reason TEXT NOT NULL,
       PRIMARY KEY(operation_id,generation))''',
)

ATTEMPT_END_SCHEMA='''CREATE TABLE IF NOT EXISTS v2_attempt_ends(
    operation_id INTEGER PRIMARY KEY REFERENCES v2_operations(id),epoch INTEGER NOT NULL,
    outcome TEXT NOT NULL,source TEXT NOT NULL CHECK(source='normal_owned_future_return'),
    evidence_sha256 TEXT NOT NULL,transition_seq INTEGER NOT NULL)'''

QUEUE_SCHEMA = ('CREATE TABLE IF NOT EXISTS v2_queue_policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1),policy_json TEXT NOT NULL)', "CREATE TABLE IF NOT EXISTS v2_queue_control(\n                singleton INTEGER PRIMARY KEY CHECK(singleton=1),mode TEXT NOT NULL\n                CHECK(mode IN ('OPEN','PAUSED')),revision INTEGER NOT NULL CHECK(revision>=1))", 'CREATE TABLE IF NOT EXISTS v2_queue_control_events(\n                revision INTEGER PRIMARY KEY,mode TEXT NOT NULL,reason TEXT NOT NULL)', 'CREATE INDEX IF NOT EXISTS v2_queue_pending ON v2_operations(state,owner,client,id)')

# Additive performance objects do not alter the frozen stored table layouts.
# Existing schema6 databases are opened without DDL; use the guarded migration.
PERFORMANCE_SCHEMA = (
    'CREATE INDEX IF NOT EXISTS v2_transitions_operation_seq ON v2_transitions(operation_id, seq)',
)

ALL_SCHEMA = (*SCHEMA, *EXTRA_SCHEMA, *VERIFICATION_SCHEMA, *ROUTING_SCHEMA,
              *QUEUE_SCHEMA, ATTEMPT_END_SCHEMA, *PERFORMANCE_SCHEMA)

BASE_TABLES = _table_names((*SCHEMA, *EXTRA_SCHEMA, *VERIFICATION_SCHEMA, *ROUTING_SCHEMA))
REQUIRED_TABLES = _table_names(ALL_SCHEMA)


def initialize(connection, policy):
    """Create schema6 inside the caller's already-open atomic transaction."""
    for statement in ALL_SCHEMA:
        connection.execute(statement)
    connection.execute('INSERT OR IGNORE INTO v2_queue_policy VALUES (1,?)', (policy,))
    if connection.execute('SELECT policy_json FROM v2_queue_policy WHERE singleton=1').fetchone()[0] != policy:
        raise ValueError('Queue policy drift; offline reviewed migration required')
    connection.execute("INSERT OR IGNORE INTO v2_queue_control VALUES (1,'OPEN',1)")
    connection.execute("INSERT OR IGNORE INTO v2_queue_control_events VALUES (1,'OPEN','fixture_or_offline_migration')")


def validate_current(connection, policy):
    """Opening existing schema6 never repairs or upgrades its schema."""
    tables = frozenset(row[0] for row in connection.execute("SELECT name FROM sqlite_schema WHERE type='table'"))
    if not REQUIRED_TABLES <= tables or connection.execute('SELECT version FROM v2_meta').fetchall() != [(SCHEMA_VERSION,)]:
        raise ValueError('Canonical runtime requires intact schema6')
    if connection.execute('SELECT policy_json FROM v2_queue_policy WHERE singleton=1').fetchall() != [(policy,)]:
        raise ValueError('Queue policy drift; offline reviewed migration required')
