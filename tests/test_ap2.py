import json
from pathlib import Path

import pytest

from agentpay.ap2 import constraints as c
from agentpay.ap2.jose import MandateError, b64u, dumps, generate_key, sha256, sign_jws, verify_jws
from agentpay.ap2.sdjwt import SD, issue, parse, redact, resolve

SPEC = json.loads((Path(__file__).parent / "fixtures/ap2-spec-examples.json").read_text())


# ── 用 AP2 官方规范文档里的示例令牌做互操作验证 ──
def test_spec_payment_chain():
    opened = resolve(parse(SPEC["paymentOpen"]))["delegate_payload"][0]
    assert opened["constraints"][1]["allowed"][0]["id"] == "merchant_1"
    closed = parse(SPEC["paymentClosed"])
    verify_jws(closed.jwt, opened["cnf"]["jwk"])
    assert resolve(closed)["sd_hash"] == sha256(SPEC["paymentOpen"])
    assert SPEC["paymentChain"] == SPEC["paymentOpen"] + "~" + SPEC["paymentClosed"]


def test_spec_checkout_binds_payment():
    opened = resolve(parse(SPEC["checkoutOpen"]))["delegate_payload"][0]
    parsed = parse(SPEC["checkoutClosed"])
    verify_jws(parsed.jwt, opened["cnf"]["jwk"])
    closed = resolve(parsed)["delegate_payload"][0]
    payment = resolve(parse(SPEC["paymentClosed"]))["delegate_payload"][0]
    assert sha256(closed["checkout_jwt"]) == closed["checkout_hash"] == payment["transaction_id"]


# ── JOSE / SD-JWT ──
def test_rejects_alg_none_and_wrong_key():
    key = generate_key("k")
    jwt = sign_jws({}, {"a": 1}, key)
    assert verify_jws(jwt, key.jwk) == {"a": 1}
    body = jwt.split(".")[1]
    for bad, jwk in ((f"{b64u(dumps({'alg': 'none'}))}.{body}.", key.jwk), (jwt, generate_key("x").jwk), (jwt, None), ("a.b", key.jwk)):
        with pytest.raises(MandateError):
            verify_jws(bad, jwk)


def test_selective_disclosure():
    key = generate_key("k")
    token = issue({}, {"open": 1, "secret": SD("s"), "allowed": [SD({"id": "a"}), SD({"id": "b"})]}, key)
    assert resolve(parse(token)) == {"open": 1, "secret": "s", "allowed": [{"id": "a"}, {"id": "b"}]}
    assert resolve(parse(redact(token, lambda v: v == {"id": "b"}))) == {"open": 1, "allowed": [{"id": "b"}]}
    with pytest.raises(MandateError, match="未被引用"):
        resolve(parse(token + b64u(dumps(["salt", "injected", 1])) + "~"))
    hidden = redact(issue({}, {"constraints": [SD({"type": "x"})]}, key), lambda v: False)
    with pytest.raises(MandateError, match="未披露"):
        resolve(parse(hidden))


# ── 约束 ──
def _pay(amount=100, extra=(), usage=c.Usage(), now=1_800_000_000, currency="CNY", **kw):
    opened = {"constraints": [{"type": "payment.amount_range", "currency": "CNY", "max": 100},
                              {"type": "payment.reference", "conditional_transaction_id": "ref"}, *extra]}
    closed = {"payment_amount": {"amount": amount, "currency": currency}, "payee": {"id": "m"}, "payment_instrument": {"id": "i"}}
    c.check_payment(opened, closed, usage=usage, now=now, **kw)


def test_amount_bounds():
    _pay(100)
    for bad in (101, 0, -5, 1.5, True, "100"):
        with pytest.raises(MandateError):
            _pay(bad)
    with pytest.raises(MandateError):
        _pay(100, currency="USD")


def test_unknown_constraint_and_reference_fail_closed():
    with pytest.raises(MandateError, match="未知约束"):
        _pay(extra=[{"type": "payment.future"}])
    with pytest.raises(MandateError, match="不是同一组"):
        _pay(checkout_ref="other")
    with pytest.raises(MandateError, match="payment.budget"):
        _pay(extra=[{"type": "payment.agent_recurrence", "frequency": "DAILY"}])


def test_budget_uses_major_units_and_one_shot():
    rec = [{"type": "payment.agent_recurrence", "frequency": "ON_DEMAND", "max_occurrences": 3},
           {"type": "payment.budget", "max": 1.99, "currency": "CNY"}]
    _pay(100, rec, c.Usage(99, 1, 1))
    with pytest.raises(MandateError, match="总预算"):
        _pay(100, rec, c.Usage(100, 1, 1))
    with pytest.raises(MandateError, match="最多 3 次"):
        _pay(1, rec, c.Usage(0, 3, 1))
    with pytest.raises(MandateError, match="一次性"):
        _pay(usage=c.Usage(1, 1, 1))
    assert c.to_minor(500, "JPY") == 500


def test_period_start_in_beijing_time():
    from datetime import datetime
    now = int(datetime(2026, 12, 29, 0, 30, tzinfo=c.CN).timestamp())  # 周二，UTC 仍是 28 日
    starts = {f: datetime.fromtimestamp(c.period_start(now, f), c.CN).strftime("%m-%d %H") for f in ("DAILY", "WEEKLY", "MONTHLY", "QUARTERLY", "ANNUALLY")}
    assert starts == {"DAILY": "12-29 00", "WEEKLY": "12-28 00", "MONTHLY": "12-01 00", "QUARTERLY": "10-01 00", "ANNUALLY": "01-01 00"}


def test_line_items_need_real_matching():
    rule = lambda q, *ids: {"quantity": q, "acceptable_items": [{"id": i} for i in ids]}
    line = lambda q, i: {"quantity": q, "product": {"id": i}}
    # 贪心会把 a 分给第一条规则而失败，最大流可以回退
    assert c.line_items_match([rule(1, "a", "b"), rule(1, "a")], [line(1, "a"), line(1, "b")])
    assert not c.line_items_match([rule(1, "a"), rule(1, "b")], [line(2, "a")])
    assert not c.line_items_match([rule(1, "a")], [line(1, "a"), line(1, "gift")])
    assert not c.line_items_match([rule(1, "a")], [line(-1, "a"), line(2, "a")])
