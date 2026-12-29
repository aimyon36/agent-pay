"""商户：签名订单，校验购物授权，发起扣款，出具购物回执。"""
from ..ap2.constraints import check_checkout
from ..ap2.jose import Key, MandateError, random_id, sha256, sign_jws, verify_jws
from ..ap2.mandates import sign_receipt, verify_mandate

CHECKOUT_TTL = 1800


class Merchant:
    def __init__(self, key: Key, name: str, website: str, catalog: list[dict], processor, store, audit, clock, user_key_of):
        self._key, self.info = key, {"id": key.kid, "name": name, "website": website}
        self.catalog = {p["id"]: dict(p) for p in catalog}
        self.processor, self.store, self.audit = processor, store, audit
        self.clock, self.user_key_of = clock, user_key_of

    @property
    def jwk(self) -> dict:
        return self._key.jwk

    def create_checkout(self, lines: list[dict]) -> dict:
        items = []
        for n, line in enumerate(lines, 1):
            p = self.catalog.get(line["id"])
            if not p or type(line["quantity"]) is not int or not 0 < line["quantity"] <= p["stock"]:
                raise ValueError("商品不存在或库存不足")
            items.append({"id": f"line_{n}", "quantity": line["quantity"], "product": {k: p[k] for k in ("id", "title", "price")}})
        now, order_id, nonce = self.clock(), f"ord_{random_id(9)}", random_id()
        checkout = {"order_id": order_id, "merchant": self.info, "line_items": items, "currency": "CNY",
                    "total": sum(i["quantity"] * i["product"]["price"] for i in items), "iat": now, "exp": now + CHECKOUT_TTL}
        jwt = sign_jws({"typ": "JWT", "kid": self._key.kid}, checkout, self._key)
        self.store.run("INSERT INTO checkouts(id,merchant,jwt,nonce,status,expires_at) VALUES(?,?,?,?,'open',?)", order_id, self.info["id"], jwt, nonce, checkout["exp"])
        return {"order_id": order_id, "checkout_jwt": jwt, "nonce": nonce}

    def complete(self, order_id: str, mandate: str, payment_token: str) -> dict:
        reference = sha256(mandate.rpartition("~~")[2])
        try:
            # 示例中各角色共用一个库，故订单、库存、扣款可放进同一事务；跨机构部署需改为消息加冲正。
            with self.store.tx():
                row = self.store.one("SELECT * FROM checkouts WHERE id=? AND merchant=?", order_id, self.info["id"])
                if not row or row["status"] != "open" or self.clock() >= row["expires_at"]:
                    raise MandateError("invalid_mandate", "订单不存在、已完成或已过期")
                v = verify_mandate(mandate, "checkout", aud=self.info["id"], now=self.clock(), user_key_of=self.user_key_of)
                if v.nonce != row["nonce"]:
                    raise MandateError("invalid_credential", "nonce 不匹配")
                digest = sha256(row["jwt"])
                if v.closed.get("checkout_hash") != digest or v.closed.get("checkout_jwt") != row["jwt"]:
                    raise MandateError("invalid_mandate", "授权对应的不是当前订单")
                checkout = verify_jws(row["jwt"], self.jwk)
                if v.open:
                    check_checkout(v.open, checkout)
                for item in checkout["line_items"]:
                    p = self.catalog[item["product"]["id"]]
                    if p["stock"] < item["quantity"]:
                        raise MandateError("invalid_mandate", "库存不足")
                payment_receipt = self.processor.charge(merchant=self.info, checkout=checkout, checkout_hash=digest,
                                                        checkout_ref=v.open_reference, user=v.user, token=payment_token)
                receipt = sign_receipt(self._key, reference=v.reference, iat=self.clock(), order_id=order_id)
                self.store.run("UPDATE checkouts SET status='paid', mandate=?, receipt=? WHERE id=?", mandate, receipt, order_id)
                self.audit.append("商户", "订单完成", merchant=self.info["id"], order=order_id)
                for item in checkout["line_items"]:
                    self.catalog[item["product"]["id"]]["stock"] -= item["quantity"]
            return {"checkout_receipt": receipt, "payment_receipt": payment_receipt}
        except MandateError as e:
            # e.receipt 若已存在，说明是支付处理方的拒绝，一并保留。
            e.receipt = e.receipt or sign_receipt(self._key, reference=reference, iat=self.clock(), error=e)
            self.audit.append("商户", "拒绝订单", merchant=self.info["id"], order=order_id, code=e.code, reason=str(e))
            raise
