"""可信界面（Trusted Surface）：唯一能调用用户私钥的地方，必须是确定性代码，不含 LLM。"""
from ..ap2.constraints import yuan
from ..ap2.jose import Key, MandateError, parse_jws, sha256, thumbprint, verify_jws
from ..ap2.mandates import VCT, open_reference, sign_direct, sign_open
from ..ap2.sdjwt import SD

FREQUENCY = {"DAILY": "每天", "WEEKLY": "每周", "MONTHLY": "每月", "ON_DEMAND": "按需"}
MAX_VALID_DAYS = 180


class TrustedSurface:
    def __init__(self, user_key: Key, kya, merchant_keys: dict, audit, clock):
        self._key = user_key
        self.kya, self.merchant_keys, self.audit, self.clock = kya, merchant_keys, audit, clock

    def render(self, p: dict) -> list[str]:
        """给用户看的授权内容，由待签内容直接生成，不采用智能体提供的说明文字。"""
        lines = [
            "可购买：" + "；".join(f"{' / '.join(a['title'] for a in i['acceptable_items'])} ×{i['quantity']}" for i in p["items"]),
            "限商户：" + "、".join(m["name"] for m in p["merchants"]),
            f"单笔上限：{yuan(p['max_amount'])}",
            f"扣款账户：{p['instrument']['description']}",
            f"有效期：{p['valid_days']} 天",
        ]
        if p.get("frequency"):
            lines.append(f"重复：{FREQUENCY[p['frequency']]}一次，最多 {p['max_occurrences']} 次，总预算 ¥{p['budget']:,.2f}")
        else:
            lines.append("重复：仅一次")
        return lines

    def authorize(self, p: dict, agent_jwk: dict) -> dict:
        """用户确认后签发一对开放授权。调用本方法即代表用户已在界面上完成身份验证与同意。"""
        agent = self.kya.require(thumbprint(agent_jwk))
        if type(p["max_amount"]) is not int or p["max_amount"] <= 0 or not 0 < p["valid_days"] <= MAX_VALID_DAYS:
            raise ValueError("授权金额或有效期超出允许范围")
        now = self.clock()
        base = {"cnf": {"jwk": agent_jwk}, "iat": now, "exp": now + int(p["valid_days"] * 86400)}
        merchants = [SD(m) for m in p["merchants"]]
        checkout = sign_open({
            "vct": VCT["checkout"][0],
            "constraints": [
                {"type": "checkout.allowed_merchants", "allowed": merchants},
                {"type": "checkout.line_items", "items": [
                    {"id": f"line_{n}", "quantity": i["quantity"], "acceptable_items": [SD(a) for a in i["acceptable_items"]]}
                    for n, i in enumerate(p["items"], 1)]},
            ], **base}, self._key)
        constraints = [
            {"type": "payment.amount_range", "currency": "CNY", "max": p["max_amount"]},
            {"type": "payment.allowed_payees", "allowed": merchants},
            {"type": "payment.allowed_payment_instruments", "allowed": [SD(p["instrument"])]},
            {"type": "payment.reference", "conditional_transaction_id": open_reference(checkout)},
        ]
        if p.get("frequency"):
            constraints += [
                {"type": "payment.agent_recurrence", "frequency": p["frequency"], "max_occurrences": p["max_occurrences"]},
                {"type": "payment.budget", "max": p["budget"], "currency": "CNY"},
            ]
        payment = sign_open({"vct": VCT["payment"][0], "constraints": constraints, **base}, self._key)
        self.audit.append("可信界面", "用户签发授权", user=self._key.kid, agent=agent["id"], terms=self.render(p))
        return {"checkout": checkout, "payment": payment, "exp": base["exp"]}

    def view_checkout(self, checkout_jwt: str) -> dict:
        """验过商户签名的订单原文；用户看到的就是商户承诺的。"""
        header, _ = parse_jws(checkout_jwt)
        checkout = verify_jws(checkout_jwt, self.merchant_keys.get(header.get("kid")))
        if checkout["merchant"]["id"] != header["kid"]:
            raise MandateError("invalid_credential", "订单签名与商户不符")
        return checkout

    def approve_checkout(self, checkout_jwt: str, instrument: dict, agent_jwk: dict, *, merchant_nonce: str, cp_nonce: str) -> dict:
        """人在场模式：用户逐笔确认，直接签发 closed mandate。"""
        c = self.view_checkout(checkout_jwt)
        digest, now, cnf = sha256(checkout_jwt), self.clock(), {"jwk": agent_jwk}
        checkout = sign_direct({"vct": VCT["checkout"][1], "checkout_jwt": checkout_jwt, "checkout_hash": digest, "cnf": cnf},
                               self._key, aud=c["merchant"]["id"], nonce=merchant_nonce, iat=now)
        payment = sign_direct({"vct": VCT["payment"][1], "transaction_id": digest, "payee": c["merchant"],
                               "payment_amount": {"amount": c["total"], "currency": c["currency"]},
                               "payment_instrument": instrument, "cnf": cnf},
                              self._key, aud="credential-provider", nonce=cp_nonce, iat=now)
        self.audit.append("可信界面", "用户逐笔确认", user=self._key.kid, order=c["order_id"], amount=c["total"])
        return {"checkout": checkout, "payment": payment}
