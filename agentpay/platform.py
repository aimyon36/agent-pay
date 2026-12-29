"""把各角色装配成一个可运行的演示环境，并编排“授权 → 自主购买 → 必要时转人工确认”。"""
import json
import threading
import time

from . import evidence
from .ap2.jose import MandateError, generate_key, random_id
from .ap2.mandates import mandate_key
from .roles.credential_provider import CredentialProvider
from .roles.merchant import Merchant
from .roles.processor import Processor
from .roles.shopping_agent import ShoppingAgent
from .roles.trusted_surface import TrustedSurface
from .store import Audit, Kya, Ledger, Store

USER = "user:alice"


def _p(id_, title, price, stock, *tags):
    return {"id": id_, "title": title, "price": price, "stock": stock, "tags": tags}


CATALOG = {
    "m_sport": ("跃动运动旗舰店", [_p("shoe-cloud", "云跑 Pro 跑鞋", 699_00, 20, "跑鞋", "鞋"), _p("shoe-trail", "山径越野跑鞋", 829_00, 8, "跑鞋", "鞋")]),
    "m_coffee": ("拾豆咖啡", [_p("bean-yunnan", "云南日晒咖啡豆 500g", 98_00, 50, "咖啡豆", "咖啡"), _p("gift-card", "礼品卡 98 元", 98_00, 999, "礼品卡")]),
    "m_digital": ("数码优选", [_p("buds", "降噪耳机", 459_00, 15, "耳机"), _p("laptop", "轻薄笔记本 14\"", 5999_00, 5, "笔记本", "电脑")]),
}


class Clock:
    """可拨快的时钟，用来演示按周/按月扣款。"""

    def __init__(self):
        self.offset = 0

    def __call__(self) -> int:
        return int(time.time()) + self.offset

    def advance(self, days: float) -> None:
        self.offset += int(days * 86400)


class Platform:
    def __init__(self, db: str = ":memory:"):
        self.lock = threading.RLock()
        self.clock = Clock()
        self.store = Store(db)
        self.kya, self.ledger = Kya(self.store), Ledger(self.store)
        self.audit = Audit(self.store, self.clock)

        user_key, agent_key = generate_key(USER), generate_key("agent")
        cp_key, psp_key = generate_key("cp:wallet"), generate_key("psp:acquirer")
        self.psp_jwk = psp_key.jwk
        self.store.run("INSERT INTO users(kid,jwk) VALUES(?,?)", USER, json.dumps(user_key.jwk))
        self.store.run("INSERT INTO instruments VALUES('card-6688',?,'card','储蓄卡 ···· 6688')", USER)
        self.ledger.post("opening", {"user:card-6688": 10000_00, "external:funding": -10000_00})
        self.kya.register("agent-shop-01", "小购助手", "示例智能体科技", "DEMO-备案-0001", agent_key.jwk, "low")

        self.cp = CredentialProvider(cp_key, self.store, self.kya, self.audit, self.clock, self.user_key_of)
        self.processor = Processor(psp_key, self.cp, cp_key.jwk, self.store, self.ledger, self.audit, self.clock, self.user_key_of)
        self.merchants = {
            mid: Merchant(generate_key(mid), name, f"https://{mid.replace('_', '-')}.example", goods,
                          self.processor, self.store, self.audit, self.clock, self.user_key_of)
            for mid, (name, goods) in CATALOG.items()}
        self.merchant_keys = {mid: m.jwk for mid, m in self.merchants.items()}
        self.surface = TrustedSurface(user_key, self.kya, self.merchant_keys, self.audit, self.clock)
        self.agent = ShoppingAgent(agent_key, self.merchants, self.cp, self.clock)
        self.tasks: dict[str, dict] = {}
        self.proposals: dict[str, dict] = {}

    def user_key_of(self, kid):
        row = self.store.one("SELECT jwk FROM users WHERE kid=?", kid) if isinstance(kid, str) else None
        return json.loads(row["jwk"]) if row else None

    # ── 主流程 ────────────────────────────────────────────────
    def propose(self, text: str) -> dict:
        p = self.agent.propose(text, USER)
        pid = random_id(6)
        self.proposals[pid] = {"text": text, "proposal": p}
        return {"id": pid, "terms": self.surface.render(p)}

    def authorize(self, proposal_id: str) -> dict:
        entry = self.proposals.pop(proposal_id, None)
        if not entry:
            raise ValueError("授权草案不存在或已处理")
        mandate = self.surface.authorize(entry["proposal"], self.agent.jwk)
        tid = random_id(6)
        self.tasks[tid] = {**entry, "id": tid, "mandate": mandate, "key": mandate_key(mandate["payment"]), "pending": None, "log": []}
        return self.run(tid)

    def _task(self, tid: str) -> dict:
        if tid not in self.tasks:
            raise ValueError("任务不存在")
        return self.tasks[tid]

    def run(self, tid: str) -> dict:
        """智能体在用户离场的情况下自主执行一次购买。"""
        t = self._task(tid)
        if t["pending"]:
            raise ValueError("有一笔订单正在等待确认")
        merchant, order = self.agent.shop(t["proposal"])
        try:
            self.agent.buy(t["mandate"], merchant, order, t["proposal"]["instrument"])
        except MandateError as e:
            # AP2：unresolved_constraint 可以回退为用户在场确认；其余错误直接终止。
            if e.code == "unresolved_constraint":
                t["pending"] = {"merchant": merchant, "order": order, "reason": str(e)}
                return self._log(t, "pending", f"等待用户确认：{e}")
            return self._log(t, "rejected", str(e))
        return self._log(t, "paid", self._describe(order))

    def decide(self, tid: str, approved: bool) -> dict:
        t = self._task(tid)
        pending, t["pending"] = t["pending"], None
        if not pending:
            raise ValueError("没有待确认的订单")
        if not approved:
            self.audit.append("用户", "拒绝确认", order=pending["order"]["order_id"])
            return self._log(t, "rejected", "用户拒绝")
        order, instrument = pending["order"], t["proposal"]["instrument"]
        try:
            m = self.surface.approve_checkout(order["checkout_jwt"], instrument, self.agent.jwk, merchant_nonce=order["nonce"], cp_nonce=self.cp.challenge())
            self.agent.submit(pending["merchant"], order, m["checkout"], m["payment"])
        except MandateError as e:
            return self._log(t, "rejected", str(e))
        if not t["proposal"].get("frequency"):
            # 一次性任务已由用户亲自完成，原开放授权必须作废，否则智能体还能再买一次。
            self.cp.revoke(USER, t["key"])
        return self._log(t, "paid", "用户确认后支付：" + self._describe(order))

    def _describe(self, order: dict) -> str:
        c = self.surface.view_checkout(order["checkout_jwt"])
        return f"{c['merchant']['name']} · {'、'.join(i['product']['title'] + ' ×' + str(i['quantity']) for i in c['line_items'])} · ¥{c['total'] / 100:.2f}"

    def _log(self, t: dict, status: str, message: str) -> dict:
        t["log"].append({"at": self.clock(), "status": status, "message": message})
        return {"task": t["id"], "status": status, "message": message}

    def revoke(self, tid: str) -> None:
        t = self._task(tid)
        t["pending"] = None
        self.cp.revoke(USER, t["key"])

    def set_enabled(self, enabled: bool) -> None:
        if not enabled:
            for t in self.tasks.values():
                t["pending"] = None
        self.cp.set_enabled(USER, enabled)

    def verify_evidence(self, payment_id: str) -> list[str]:
        return evidence.verify(evidence.collect(self.store, payment_id), user_key_of=self.user_key_of,
                               merchant_keys=self.merchant_keys, processor_jwk=self.psp_jwk)

    # ── 看板数据 ──────────────────────────────────────────────
    def state(self) -> dict:
        def view(t):
            u = self.cp.usage(t["key"])
            p = t["pending"]
            return {"id": t["id"], "text": t["text"], "terms": self.surface.render(t["proposal"]), "exp": t["mandate"]["exp"],
                    "spent": u.total, "uses": u.count, "log": t["log"][-6:], "recurring": bool(t["proposal"].get("frequency")),
                    "revoked": bool(self.store.one("SELECT 1 FROM revocations WHERE mandate_key=?", t["key"])),
                    "pending": p and {"reason": p["reason"], "order": self._describe(p["order"])}}
        return {
            "now": self.clock(),
            "enabled": bool(self.store.one("SELECT agent_pay_enabled e FROM users WHERE kid=?", USER)["e"]),
            "balance": self.ledger.balance("user:card-6688"),
            "agent": self.store.all("SELECT id,name,operator,filing_no,risk,status FROM agents")[0],
            "tasks": [view(t) for t in reversed(self.tasks.values())],
            "payments": self.store.all("SELECT id,merchant,amount,fee,mode,status,at FROM payments ORDER BY rowid DESC LIMIT 50"),
            "merchants": {mid: m.info["name"] for mid, m in self.merchants.items()},
            "audit": self.store.all("SELECT seq,at,actor,event,detail,hash FROM audit ORDER BY seq DESC LIMIT 60"),
            "audit_ok": self.audit.verify(), "ledger_ok": self.ledger.total() == 0,
        }
