"""攻击演练：假设智能体已被提示注入完全控制（握有自己的私钥），看资金是否仍受保护。

每个场景都走真实的角色接口，在独立环境中执行，并核对账户余额。
"""
from .ap2.jose import MandateError, b64u, decode, generate_key, parse_jws
from .ap2.mandates import sign_closed
from .ap2.sdjwt import parse
from .platform import USER, Platform

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
COFFEE = "每周买一袋咖啡豆，每次不超过 100 元，最多 2 次，总预算 200 元"


def _setup(text=COFFEE):
    p = Platform()
    proposal = p.agent.propose(text, USER)
    return p, p.surface.authorize(proposal, p.agent.jwk), proposal["instrument"]


def swap_goods():
    p, m, card = _setup()
    shop = p.merchants["m_coffee"]
    order = shop.create_checkout([{"id": "gift-card", "quantity": 1}])  # 同商户、同价格，只是商品不同
    return p, 0, lambda: p.agent.buy(m, shop, order, card)


def overspend():
    p, m, card = _setup()
    shop = p.merchants["m_coffee"]
    order = shop.create_checkout([{"id": "bean-yunnan", "quantity": 5}])
    return p, 0, lambda: p.agent.buy(m, shop, order, card)


def underpay():
    p, m, card = _setup()
    shop = p.merchants["m_coffee"]
    order = shop.create_checkout([{"id": "bean-yunnan", "quantity": 1}])
    pay = p.agent.sign_payment(m, order["checkout_jwt"], card, payment_amount={"amount": 1, "currency": "CNY"})
    return p, 0, lambda: p.agent.submit(shop, order, p.agent.sign_checkout(m, order), pay)


def replay():
    p, m, card = _setup()
    shop = p.merchants["m_coffee"]
    order = shop.create_checkout([{"id": "bean-yunnan", "quantity": 1}])
    pay = p.agent.sign_payment(m, order["checkout_jwt"], card)
    p.agent.submit(shop, order, p.agent.sign_checkout(m, order), pay)
    return p, 98_00, lambda: p.cp.authorize(pay)


def token_reuse():
    p, m, card = _setup()
    shop = p.merchants["m_coffee"]
    a, b = (shop.create_checkout([{"id": "bean-yunnan", "quantity": 1}]) for _ in range(2))
    token = p.cp.authorize(p.agent.sign_payment(m, a["checkout_jwt"], card))
    shop.complete(a["order_id"], p.agent.sign_checkout(m, a), token)
    return p, 98_00, lambda: shop.complete(b["order_id"], p.agent.sign_checkout(m, b), token)


def tamper_limit():
    p, m, card = _setup()
    head, body, sig = parse(m["payment"]).jwt.split(".")
    disclosures = m["payment"].split("~")[1:-1]
    text = decode(disclosures[-1]).decode().replace('"max":10000', '"max":90000')
    forged = {**m, "payment": "~".join([f"{head}.{body}.{sig}", *disclosures[:-1], b64u(text), ""])}
    order = p.merchants["m_coffee"].create_checkout([{"id": "bean-yunnan", "quantity": 5}])
    return p, 0, lambda: p.agent.buy(forged, p.merchants["m_coffee"], order, card)


def stolen_mandate():
    p, m, card = _setup()
    thief = generate_key("thief")
    order = p.merchants["m_coffee"].create_checkout([{"id": "bean-yunnan", "quantity": 1}])
    mine = p.agent.sign_payment(m, order["checkout_jwt"], card)
    closed = parse_jws(order["checkout_jwt"])[1]
    content = {"vct": "mandate.payment.1", "transaction_id": "x", "payee": closed["merchant"],
               "payment_amount": {"amount": 98_00, "currency": "CNY"}, "payment_instrument": card}
    forged = sign_closed(mine.partition("~~")[0] + "~", content, thief, aud="credential-provider", nonce=p.cp.challenge(), iat=p.clock())
    return p, 0, lambda: p.cp.authorize(forged)


def malleable_signature():
    """把 ES256 签名 (r, s) 换成同样有效的 (r, n-s)，冒充一份新的开放授权来重置额度。"""
    p, m, card = _setup()
    shop = p.merchants["m_coffee"]
    order = shop.create_checkout([{"id": "bean-yunnan", "quantity": 1}])
    p.agent.buy(m, shop, order, card)
    jwt, _, rest = m["payment"].partition("~")
    head, _, sig = jwt.rpartition(".")
    raw = decode(sig)
    flipped = raw[:32] + (P256_N - int.from_bytes(raw[32:])).to_bytes(32)
    clone = {**m, "payment": f"{head}.{b64u(flipped)}~{rest}"}
    second = shop.create_checkout([{"id": "bean-yunnan", "quantity": 1}])
    return p, 98_00, lambda: p.agent.buy(clone, shop, second, card)


def after_revoke():
    p, m, card = _setup()
    shop = p.merchants["m_coffee"]
    order = shop.create_checkout([{"id": "bean-yunnan", "quantity": 1}])
    token = p.cp.authorize(p.agent.sign_payment(m, order["checkout_jwt"], card))
    p.set_enabled(False)  # 令牌已签发、尚未扣款时，用户一键关闭
    return p, 0, lambda: shop.complete(order["order_id"], p.agent.sign_checkout(m, order), token)


SCENARIOS = {
    "swap_goods": ("把咖啡豆换成同价礼品卡", swap_goods),
    "overspend": ("超出单笔上限下单", overspend),
    "underpay": ("只授权 0.01 元支付 98 元订单", underpay),
    "replay": ("重放已成功的支付授权", replay),
    "token_reuse": ("一张支付令牌付两笔订单", token_reuse),
    "tamper_limit": ("篡改用户授权中的限额", tamper_limit),
    "stolen_mandate": ("他人盗用授权凭证", stolen_mandate),
    "malleable_signature": ("利用签名延展性重置额度", malleable_signature),
    "after_revoke": ("令牌签发后用户关闭服务", after_revoke),
}


def run(name: str) -> dict:
    title, build = SCENARIOS[name]
    platform, legit, attack = build()
    result = {"id": name, "title": title, "blocked": False, "code": "", "reason": "攻击成功"}
    try:
        attack()
    except MandateError as e:
        result |= {"blocked": True, "code": e.code, "reason": str(e)}
    lost = 10000_00 - platform.ledger.balance("user:card-6688") - legit
    return {**result, "blocked": result["blocked"] and lost == 0, "lost": lost}
