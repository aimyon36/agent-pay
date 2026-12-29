import json
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import pytest

from agentpay import attacks, evidence
from agentpay.ap2.jose import MandateError, parse_jws
from agentpay.ap2.sdjwt import parse
from agentpay.platform import USER, Platform
from agentpay.server import make_server

CARD = "user:card-6688"
SHOES = "买一双跑鞋，不超过 800 元"
LAPTOP = "买一台笔记本，不超过 6000 元"


@pytest.fixture
def p():
    platform = Platform()
    yield platform
    # 每个用例结束后，账本与审计不变量都必须成立
    assert platform.ledger.total() == 0
    assert platform.audit.verify()


def buy(p, text):
    return p.authorize(p.propose(text)["id"])


def spent(p):
    return 10000_00 - p.ledger.balance(CARD)


def test_autonomous_payment_and_fee(p):
    assert buy(p, SHOES)["status"] == "paid"
    assert spent(p) == 699_00
    assert p.ledger.balance("fee:processor") == 419  # 0.6%
    assert p.ledger.balance("merchant:m_sport") == 699_00 - 419
    assert p.merchants["m_sport"].catalog["shoe-cloud"]["stock"] == 19


def test_step_up_approve_consumes_mandate(p):
    r = buy(p, LAPTOP)
    assert r["status"] == "pending" and spent(p) == 0
    assert p.decide(r["task"], True)["status"] == "paid"
    assert spent(p) == 5999_00
    # 之后降价到自主限额以内，智能体也不能再用原授权买第二台
    p.merchants["m_digital"].catalog["laptop"]["price"] = 900_00
    assert p.run(r["task"])["status"] == "rejected"
    assert spent(p) == 5999_00


def test_step_up_reject(p):
    r = buy(p, LAPTOP)
    assert p.decide(r["task"], False)["status"] == "rejected" and spent(p) == 0
    with pytest.raises(ValueError):
        p.decide(r["task"], True)


def test_recurring_periods_and_budget(p):
    task = buy(p, attacks.COFFEE)["task"]
    assert p.run(task)["status"] == "pending"
    p.decide(task, False)
    p.clock.advance(7)
    assert p.run(task)["status"] == "paid"
    p.clock.advance(7)
    assert "最多 2 次" in p.run(task)["message"]
    assert spent(p) == 196_00


def test_expired_mandate(p):
    task = buy(p, attacks.COFFEE)["task"]
    p.clock.advance(91)
    assert p.run(task) == {"task": task, "status": "rejected", "message": "授权已过期"}


def test_revoke_and_kill_switch(p):
    task = buy(p, attacks.COFFEE)["task"]
    p.clock.advance(7)
    p.revoke(task)
    assert "撤销" in p.run(task)["message"]
    p.set_enabled(False)
    assert "关闭" in buy(p, SHOES)["message"]
    p.set_enabled(True)
    assert buy(p, SHOES)["status"] == "paid"


def test_kya(p):
    p.kya.set_status("agent-shop-01", "suspended")
    with pytest.raises(MandateError, match="冻结"):
        buy(p, SHOES)
    p.kya.set_status("agent-shop-01", "active")
    p.store.run("UPDATE agents SET risk='medium'")
    assert buy(p, SHOES)["status"] == "pending"  # 中风险限额 300 元


def test_insufficient_funds_rolls_back(p):
    p.ledger.post("spend", {CARD: -9900_00, "external:funding": 9900_00})
    assert buy(p, SHOES)["message"] == "账户余额不足"
    assert p.ledger.balance(CARD) == 100_00
    assert p.merchants["m_sport"].catalog["shoe-cloud"]["stock"] == 20
    assert p.store.one("SELECT COUNT(*) n FROM payments")["n"] == 0
    # 预占额度已释放，充值后同一授权仍可用
    p.ledger.post("topup", {CARD: 9900_00, "external:funding": -9900_00})
    assert p.run(next(iter(p.tasks)))["status"] == "paid"


def test_refund_once(p):
    buy(p, SHOES)
    pid = p.store.one("SELECT id FROM payments")["id"]
    p.processor.refund(pid, "test")
    assert spent(p) == 0 and p.ledger.balance("fee:processor") == 0
    with pytest.raises(ValueError):
        p.processor.refund(pid, "again")


def test_concurrent_double_spend(p):
    """同一张一次性授权并发提交 16 笔不同订单，只能有一笔拿到令牌。"""
    proposal = p.agent.propose(SHOES, USER)
    m = p.surface.authorize(proposal, p.agent.jwk)
    shop = p.merchants["m_sport"]
    orders = [shop.create_checkout([{"id": "shoe-cloud", "quantity": 1}]) for _ in range(16)]
    signed = [p.agent.sign_payment(m, o["checkout_jwt"], proposal["instrument"]) for o in orders]

    def attempt(s):
        try:
            return bool(p.cp.authorize(s))
        except MandateError:
            return False

    with ThreadPoolExecutor(16) as pool:
        assert sum(pool.map(attempt, signed)) == 1


def test_abandoned_reservation_expires(p):
    proposal = p.agent.propose(SHOES, USER)
    m = p.surface.authorize(proposal, p.agent.jwk)
    shop = p.merchants["m_sport"]
    order = shop.create_checkout([{"id": "shoe-cloud", "quantity": 1}])
    token = p.cp.authorize(p.agent.sign_payment(m, order["checkout_jwt"], proposal["instrument"]))
    p.clock.offset += 301
    with pytest.raises(MandateError, match="过期"):
        shop.complete(order["order_id"], p.agent.sign_checkout(m, order), token)
    p.agent.buy(m, *p.agent.shop(proposal), proposal["instrument"])
    assert spent(p) == 699_00


def test_minimal_disclosure(p):
    """出示给凭证提供方的凭证里不能出现商品信息和未使用的备选商户。"""
    proposal = p.agent.propose("买跑鞋或耳机，不超过 800 元", USER)
    assert len(proposal["merchants"]) == 2
    m = p.surface.authorize(proposal, p.agent.jwk)
    _, order = p.agent.shop(proposal)
    shown = p.agent.sign_payment(m, order["checkout_jwt"], proposal["instrument"])
    text = json.dumps([d for part in shown.split("~~") for d in map(_decoded, parse(part if part.endswith("~") else part + "~").disclosures)], ensure_ascii=False)
    assert "数码优选" in text and "跃动运动" not in text and "耳机" not in text


def _decoded(d):
    from agentpay.ap2.jose import decode_json
    return decode_json(d)


def test_error_receipt_is_signed(p):
    with pytest.raises(MandateError) as e:
        p.cp.authorize("a.b.c~")
    assert parse_jws(e.value.receipt)[1]["status"] == "Error"


def test_evidence_and_tampering(p):
    r = buy(p, LAPTOP)
    p.decide(r["task"], True)
    buy(p, SHOES)
    ids = [x["id"] for x in p.store.all("SELECT id FROM payments ORDER BY rowid")]
    bundles = [evidence.collect(p.store, i) for i in ids]
    for i in ids:
        assert len(p.verify_evidence(i)) == 4
    mixed = {**bundles[1], "payment_mandate": bundles[0]["payment_mandate"], "payment_receipt": bundles[0]["payment_receipt"]}
    with pytest.raises(MandateError):
        evidence.verify(mixed, user_key_of=p.user_key_of, merchant_keys=p.merchant_keys, processor_jwk=p.psp_jwk)


def test_audit_tamper_detected():
    p = Platform()
    buy(p, SHOES)
    head = p.audit.head()
    assert p.audit.verify(head)
    p.store.run("DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)")
    assert p.audit.verify() and not p.audit.verify(head)  # 截尾需靠外部保存的链头发现
    p.store.run("UPDATE audit SET detail='{}' WHERE seq=1")
    assert not p.audit.verify()


@pytest.mark.parametrize("name", attacks.SCENARIOS)
def test_attacks_blocked(name):
    r = attacks.run(name)
    assert r["blocked"] and r["lost"] == 0, r


def test_http_api():
    server = make_server(Platform(), 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"

    def call(path, body=None, **headers):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(base + path, data, {"Content-Type": "application/json", **headers})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    try:
        draft = call("/api/propose", {"text": SHOES})[1]["result"]
        assert call("/api/authorize", {"id": draft["id"]})[1]["result"]["status"] == "paid"
        assert call("/api/state")[1]["balance"] == 10000_00 - 699_00
        assert call("/api/propose", {"text": "随便买点"})[0] == 400
        assert call("/api/propose", {"text": SHOES}, **{"Content-Type": "text/plain"})[0] == 415
        assert call("/api/state", Host="evil.example")[0] == 403
    finally:
        server.shutdown()
        server.server_close()


def test_unused_token_cannot_move_to_another_order(p):
    proposal = p.agent.propose(SHOES, USER)
    m = p.surface.authorize(proposal, p.agent.jwk)
    shop = p.merchants["m_sport"]
    a, b = (shop.create_checkout([{"id": "shoe-cloud", "quantity": 1}]) for _ in range(2))
    token = p.cp.authorize(p.agent.sign_payment(m, a["checkout_jwt"], proposal["instrument"]))
    with pytest.raises(MandateError, match="另一笔订单"):
        shop.complete(b["order_id"], p.agent.sign_checkout(m, b), token)
    assert spent(p) == 0


def test_mandate_for_other_audience_rejected(p):
    proposal = p.agent.propose(SHOES, USER)
    m = p.surface.authorize(proposal, p.agent.jwk)
    _, order = p.agent.shop(proposal)
    signed = p.agent.sign_payment(m, order["checkout_jwt"], proposal["instrument"])
    from agentpay.ap2.mandates import verify_mandate
    with pytest.raises(MandateError, match="aud"):
        verify_mandate(signed, "payment", aud="other-wallet", now=p.clock(), user_key_of=p.user_key_of)
