"""商户支付处理方（MPP，如收单机构）：独立复核支付授权，兑付令牌，记账，出具支付回执，办理退款。"""
from ..ap2.constraints import check_amount, check_payment
from ..ap2.jose import Key, MandateError, sha256, verify_jws
from ..ap2.mandates import sign_receipt, verify_mandate
from .credential_provider import AUD

FEE_BP = 60  # 手续费 0.60%


class Processor:
    def __init__(self, key: Key, cp, cp_jwk: dict, store, ledger, audit, clock, user_key_of):
        self._key, self.cp, self.cp_jwk = key, cp, cp_jwk
        self.store, self.ledger, self.audit = store, ledger, audit
        self.clock, self.user_key_of = clock, user_key_of

    def charge(self, *, merchant: dict, checkout: dict, checkout_hash: str, checkout_ref: str | None, user: str, token: str) -> str:
        """由商户后端调用。失败时整笔回滚，异常上附带错误回执。"""
        payment_id = f"pay_{checkout_hash[:12]}"
        reference = ""
        try:
            now = self.clock()
            t = verify_jws(token, self.cp_jwk)
            if t.get("aud") != "processor" or not now < t.get("exp", 0):
                raise MandateError("invalid_credential", "支付令牌已过期或受众错误")
            v = verify_mandate(t["payment_mandate"], "payment", aud=AUD, now=now, user_key_of=self.user_key_of)
            reference = v.reference
            closed = v.closed
            check_amount(closed)
            if closed["transaction_id"] != checkout_hash:
                raise MandateError("invalid_mandate", "支付令牌绑定的是另一笔订单")
            if closed["payee"]["id"] != merchant["id"]:
                raise MandateError("invalid_mandate", "支付令牌的收款方不是当前商户")
            if closed["payment_amount"] != {"amount": checkout["total"], "currency": checkout["currency"]}:
                raise MandateError("invalid_mandate", "授权金额与订单金额不一致")
            if v.user != user:
                raise MandateError("invalid_mandate", "购物授权与支付授权不属于同一用户")
            if v.mode == "autonomous":
                if checkout_ref is None:
                    raise MandateError("unresolved_constraint", "缺少对应的购物授权")
                check_payment(v.open, closed, usage=None, now=now, checkout_ref=checkout_ref)

            with self.store.tx():
                r = self.cp.capture(t["jti"])
                account = f"user:{r['instrument']}"
                if self.ledger.balance(account) < r["amount"]:
                    raise MandateError("invalid_mandate", "账户余额不足")
                fee = (r["amount"] * FEE_BP + 5000) // 10000
                self.ledger.post(payment_id, {account: -r["amount"], f"merchant:{merchant['id']}": r["amount"] - fee, "fee:processor": fee})
                receipt = sign_receipt(self._key, reference=reference, iat=now, payment_id=payment_id,
                                       psp_confirmation_id=t["jti"], network_confirmation_id=f"net_{t['jti'][:10]}")
                self.store.run("INSERT INTO payments VALUES(?,?,?,?,?,?,?,?,?,?,'success',?,?,?)", payment_id, checkout["order_id"],
                               t["jti"], v.user, r["agent"], v.mode, merchant["id"], r["instrument"], r["amount"], fee,
                               t["payment_mandate"], receipt, now)
                self.audit.append("支付处理方", "扣款成功", payment=payment_id, agent=r["agent"], risk=t["agent"]["risk"], amount=r["amount"], merchant=merchant["id"])
            return receipt
        except MandateError as e:
            e.receipt = sign_receipt(self._key, reference=reference, iat=self.clock(), error=e, payment_id=payment_id)
            raise

    def refund(self, payment_id: str, reason: str) -> None:
        """全额原路退回。已用额度不恢复，避免智能体借“买了再退”反复消费。"""
        with self.store.tx():
            p = self.store.one("SELECT * FROM payments WHERE id=?", payment_id)
            if not p or not self.store.run("UPDATE payments SET status='refunded' WHERE id=? AND status='success'", payment_id):
                raise ValueError("支付不存在或已退款")
            self.store.run("UPDATE reservations SET status='refunded' WHERE jti=?", p["jti"])
            self.ledger.post(f"refund_{payment_id}", {f"user:{p['instrument']}": p["amount"], f"merchant:{p['merchant']}": p["fee"] - p["amount"], "fee:processor": -p["fee"]})
            self.audit.append("支付处理方", "退款", payment=payment_id, amount=p["amount"], reason=reason)
