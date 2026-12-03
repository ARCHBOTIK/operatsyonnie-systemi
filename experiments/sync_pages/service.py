"""Isolated API contract fixture: trusted principals supplied by caller, no HTTP/auth adapter."""
from base64 import b64decode, urlsafe_b64encode
from hashlib import sha256
import json
import re
import secrets
import sqlite3

ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
BASE64URL = re.compile("[A-Za-z0-9_-]+")
MAX_BODY = 4 * 1024 * 1024
MAX_ENVELOPE = 256 * 1024
FIELDS = {"operationId", "recordId", "revisionId", "parentRevisions", "keyEpoch", "envelope"}

def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

class Problem(ValueError):
    def __init__(self,status,reason,retry_after=None):
        self.status,self.retry_after = status,retry_after
        super().__init__(reason)

class Service:
    def __init__(self,path,principals,clock,requests_per_minute=600):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, vault TEXT NOT NULL, device TEXT NOT NULL,
          operation TEXT NOT NULL, body BLOB NOT NULL, UNIQUE(vault,device,operation));
        CREATE INDEX IF NOT EXISTS scope_seq ON events(vault,seq);
        CREATE TABLE IF NOT EXISTS receipts(vault TEXT NOT NULL, device TEXT NOT NULL, batch TEXT NOT NULL,
          digest BLOB NOT NULL, response BLOB NOT NULL, PRIMARY KEY(vault,device,batch));
        CREATE TABLE IF NOT EXISTS applied(vault TEXT NOT NULL, device TEXT NOT NULL,
          seq INTEGER NOT NULL, PRIMARY KEY(vault,device));
        """)
        self.principals,self.clock,self.limit = frozenset(principals),clock,requests_per_minute
        self.rates,self.tokens,self.positions = {},{},{}
        self.cursor_ttl = 900
        self.max_cursors = 8192

    def close(self):
        self.db.close()

    def authorize(self,scope):
        if scope not in self.principals:
            raise Problem(403,"forbidden")
        now = self.clock()
        window = int(now // 60)
        old,count = self.rates.get(scope,(window,0))
        count = count if old == window else 0
        if count >= self.limit:
            raise Problem(429,"rate_limited",max(1,60-int(now)%60))
        self.rates[scope] = window,count+1

    def push(self,scope,key,body):
        self.authorize(scope)
        if len(body) > MAX_BODY:
            raise Problem(413,"payload_too_large")
        if not isinstance(key,str) or not ID.fullmatch(key):
            raise Problem(400,"invalid_batch_id")
        digest = sha256(body).digest()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            receipt = self.db.execute(
                "SELECT digest,response FROM receipts WHERE vault=? AND device=? AND batch=?",(*scope,key)
            ).fetchone()
            if receipt:
                if receipt[0] != digest:
                    raise Problem(409,"idempotency_conflict")
                return json.loads(receipt[1])
            try:
                payload = json.loads(body)
            except (UnicodeError, ValueError, RecursionError):
                raise Problem(400,"invalid_json") from None
            if (not isinstance(payload,dict) or set(payload) != {"schemaVersion","changes"} or
                type(payload["schemaVersion"]) is not int or payload["schemaVersion"] != 1 or
                not isinstance(payload["changes"],list) or not 1 <= len(payload["changes"]) <= 100):
                raise Problem(400,"invalid_batch")
            accepted = {}
            for event in payload["changes"]:
                self.validate_event(event)
                op = event["operationId"]
                if op in accepted:
                    raise Problem(400,"duplicate_operation_in_batch")
                encoded = wire(event)
                existing = self.db.execute(
                    "SELECT body FROM events WHERE vault=? AND device=? AND operation=?",(*scope,op)
                ).fetchone()
                if existing and existing[0] != encoded:
                    raise Problem(409,"idempotency_conflict")
                if not existing:
                    self.db.execute("INSERT INTO events(vault,device,operation,body) VALUES(?,?,?,?)",(*scope,op,encoded))
                accepted[op] = None
            value = {"batchId":key,"acceptedOperationIds":list(accepted)}
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?,?)",(*scope,key,digest,wire(value)))
            return value

    @staticmethod
    def validate_event(event):
        valid_id = lambda x:isinstance(x,str) and ID.fullmatch(x) is not None
        if (not isinstance(event,dict) or set(event) != FIELDS or
            not all(valid_id(event[k]) for k in ("operationId","recordId","revisionId")) or
            not isinstance(event["parentRevisions"],list) or len(event["parentRevisions"])>8 or
            not all(valid_id(x) for x in event["parentRevisions"]) or
            len(set(event["parentRevisions"]))!=len(event["parentRevisions"]) or
            type(event["keyEpoch"]) is not int or not 1 <= event["keyEpoch"] <= 2147483647):
            raise Problem(400,"invalid_mutation")
        envelope = event["envelope"]
        if not isinstance(envelope,str):
            raise Problem(400,"invalid_envelope")
        if len(envelope) > 349526:
            raise Problem(413,"payload_too_large")
        if not BASE64URL.fullmatch(envelope):
            raise Problem(400,"invalid_envelope")
        try:
            decoded = b64decode(envelope+"="*(-len(envelope)%4),altchars=b"-_",validate=True)
        except ValueError:
            raise Problem(400,"invalid_envelope") from None
        if len(decoded)>MAX_ENVELOPE:
            raise Problem(413,"payload_too_large")
        if not decoded or urlsafe_b64encode(decoded).rstrip(b"=").decode() != envelope:
            raise Problem(400,"invalid_envelope")

    def get_position(self,scope,token):
        value = self.tokens.get(token)
        if value is None or value[0] != scope or self.clock() >= value[3]:
            raise Problem(410,"cursor_expired_or_out_of_scope")
        return value[1:3]

    def make_token(self,scope,last,ceiling):
        now = self.clock()
        point = scope,last,ceiling
        prior = self.positions.get(point)
        if prior and self.tokens[prior][3] > now:
            return prior
        for token,(s,a,b,expiry) in tuple(self.tokens.items()):
            if now >= expiry:
                del self.tokens[token]
                del self.positions[(s,a,b)]
        if len(self.tokens) >= self.max_cursors:
            raise Problem(503,"cursor_capacity")
        token = secrets.token_urlsafe(24)
        self.tokens[token] = scope,last,ceiling,now+self.cursor_ttl
        self.positions[point] = token
        return token

    def pull(self,scope,cursor=None,limit=50):
        self.authorize(scope)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise Problem(400,"invalid_limit")
        if cursor is None:
            current = self.db.execute("SELECT seq FROM applied WHERE vault=? AND device=?",scope).fetchone()
            last = current[0] if current else 0
            ceiling, = self.db.execute("SELECT COALESCE(MAX(seq),0) FROM events WHERE vault=?",(scope[0],)).fetchone()
        else:
            last,ceiling = self.get_position(scope,cursor)
        rows = self.db.execute(
            "SELECT seq,body FROM events WHERE vault=? AND seq>? AND seq<=? ORDER BY seq LIMIT ?",
            (scope[0],last,ceiling,limit+1))
        changes = []
        # 32 ASCII token chars and the longer boolean form reserve all page framing.
        used = len(wire({"schemaVersion":1,"changes":[],"cursor":"x"*32,"hasMore":False}))
        more = False
        for seq,body in rows:
            length = len(body)+bool(changes)
            if len(changes) == limit or used+length>MAX_BODY:
                more = True
                break
            changes.append(json.loads(body))
            used += length
            last = seq
        return {"schemaVersion":1,"changes":changes,"cursor":self.make_token(scope,last,ceiling),"hasMore":more}

    def ack(self,scope,token):
        self.authorize(scope)
        last,_ = self.get_position(scope,token)
        with self.db:
            self.db.execute("""
                INSERT INTO applied VALUES(?,?,?) ON CONFLICT(vault,device)
                DO UPDATE SET seq=MAX(applied.seq,excluded.seq)
            """,(*scope,last))
