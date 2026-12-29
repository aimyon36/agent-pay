"""SQLite 存储：事务、KYA 登记、复式账本、哈希链审计日志。"""
import sqlite3
import threading
from contextlib import contextmanager

from .ap2.jose import MandateError, canonical, dumps, sha256, thumbprint

SCHEMA = """
CREATE TABLE users(kid TEXT PRIMARY KEY, jwk TEXT NOT NULL, agent_pay_enabled INTEGER NOT NULL DEFAULT 1);
CREATE TABLE instruments(id TEXT PRIMARY KEY, user TEXT NOT NULL, type TEXT NOT NULL, description TEXT NOT NULL);
CREATE TABLE agents(id TEXT PRIMARY KEY, name TEXT NOT NULL, operator TEXT NOT NULL, filing_no TEXT NOT NULL,
  thumbprint TEXT NOT NULL UNIQUE, risk TEXT NOT NULL CHECK(risk IN ('low','medium','high')),
  status TEXT NOT NULL DEFAULT 'active');
CREATE TABLE nonces(nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE revocations(mandate_key TEXT PRIMARY KEY, user TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE reservations(jti TEXT PRIMARY KEY, mandate_key TEXT, user TEXT NOT NULL, agent TEXT NOT NULL,
  transaction_id TEXT NOT NULL, instrument TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount > 0),
  status TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX by_mandate ON reservations(mandate_key);
CREATE INDEX by_transaction ON reservations(transaction_id);
CREATE TABLE checkouts(id TEXT PRIMARY KEY, merchant TEXT NOT NULL, jwt TEXT NOT NULL, nonce TEXT NOT NULL,
  status TEXT NOT NULL, expires_at INTEGER NOT NULL, mandate TEXT, receipt TEXT);
CREATE TABLE payments(id TEXT PRIMARY KEY, checkout_id TEXT NOT NULL, jti TEXT NOT NULL UNIQUE, user TEXT NOT NULL,
  agent TEXT NOT NULL, mode TEXT NOT NULL, merchant TEXT NOT NULL, instrument TEXT NOT NULL, amount INTEGER NOT NULL,
  fee INTEGER NOT NULL, status TEXT NOT NULL, mandate TEXT NOT NULL, receipt TEXT NOT NULL, at INTEGER NOT NULL);
CREATE TABLE ledger(seq INTEGER PRIMARY KEY, txn TEXT NOT NULL, account TEXT NOT NULL, amount INTEGER NOT NULL);
CREATE INDEX by_account ON ledger(account);
CREATE TABLE audit(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
  detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
"""

# 单笔自主支付上限（分），按智能体风险等级。超过即要求用户本人确认。
AUTONOMOUS_LIMIT = {"low": 1000_00, "medium": 300_00, "high": 0}


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._lock = threading.RLock()
        self._depth = 0

    @contextmanager
    def tx(self):
        """可重入事务：内层并入外层，任何异常使整体回滚。"""
        with self._lock:
            if self._depth == 0:
                self.db.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield self
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    self.db.execute("ROLLBACK")
                raise
            self._depth -= 1
            if self._depth == 0:
                self.db.execute("COMMIT")

    def run(self, sql: str, *args) -> int:
        with self._lock:
            return self.db.execute(sql, args).rowcount

    def one(self, sql: str, *args):
        with self._lock:
            return self.db.execute(sql, args).fetchone()

    def all(self, sql: str, *args) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]


class Kya:
    """KYA（了解你的智能体）：登记身份、运营方、备案号、公钥与风险等级。"""

    def __init__(self, store: Store):
        self.store = store

    def register(self, agent_id: str, name: str, operator: str, filing_no: str, jwk: dict, risk: str) -> None:
        if not filing_no:
            raise ValueError("智能体必须提供备案号")
        self.store.run("INSERT INTO agents(id,name,operator,filing_no,thumbprint,risk) VALUES(?,?,?,?,?,?)",
                       agent_id, name, operator, filing_no, thumbprint(jwk), risk)

    def require(self, print_: str | None) -> dict:
        row = self.store.one("SELECT * FROM agents WHERE thumbprint=?", print_)
        if not row:
            raise MandateError("invalid_mandate", "KYA：智能体未登记")
        if row["status"] != "active":
            raise MandateError("invalid_mandate", "KYA：智能体已被冻结")
        return dict(row)

    def set_status(self, agent_id: str, status: str) -> None:
        self.store.run("UPDATE agents SET status=? WHERE id=?", status, agent_id)


class Ledger:
    """复式记账：每笔分录合计为零。"""

    def __init__(self, store: Store):
        self.store = store

    def balance(self, account: str) -> int:
        return self.store.one("SELECT COALESCE(SUM(amount),0) b FROM ledger WHERE account=?", account)["b"]

    def post(self, txn: str, legs: dict[str, int]) -> None:
        if sum(legs.values()) != 0:
            raise ValueError("分录不平")
        with self.store.tx():
            for account, amount in legs.items():
                self.store.run("INSERT INTO ledger(txn,account,amount) VALUES(?,?,?)", txn, account, amount)

    def total(self) -> int:
        return self.store.one("SELECT COALESCE(SUM(amount),0) b FROM ledger")["b"]


class Audit:
    """哈希链审计日志。改动任一历史记录都会断链；链头应定期存到外部以防整体重写。"""

    def __init__(self, store: Store, clock):
        self.store, self.clock = store, clock

    @staticmethod
    def _hash(at, actor, event, detail, prev) -> str:
        return sha256(canonical([at, actor, event, detail, prev]))

    def append(self, actor: str, event: str, **detail) -> None:
        with self.store.tx():
            prev, at, text = self.head(), self.clock(), dumps(detail)
            self.store.run("INSERT INTO audit(at,actor,event,detail,prev,hash) VALUES(?,?,?,?,?,?)",
                           at, actor, event, text, prev, self._hash(at, actor, event, text, prev))

    def head(self) -> str:
        row = self.store.one("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1")
        return row["hash"] if row else "genesis"

    def verify(self, expected_head: str | None = None) -> bool:
        prev = "genesis"
        for r in self.store.all("SELECT * FROM audit ORDER BY seq"):
            if r["prev"] != prev or r["hash"] != self._hash(r["at"], r["actor"], r["event"], r["detail"], prev):
                return False
            prev = r["hash"]
        return expected_head in (None, prev)
