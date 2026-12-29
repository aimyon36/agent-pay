"""凭证提供方（Credential Provider，如钱包/发卡行）：校验支付授权、KYA、限额，预占额度并签发一次性支付令牌。"""
from ..ap2.constraints import Usage, check_amount, check_payment, yuan
from ..ap2.jose import Key, MandateError, random_id, sha256, sign_jws
from ..ap2.mandates import sign_receipt, verify_mandate
from ..store import AUTONOMOUS_LIMIT

AUD = "credential-provider"
TOKEN_TTL = 300
_LIVE = "(status IN ('captured','refunded') OR (status='reserved' AND expires_at>?))"


class CredentialProvider:
    def __init__(self, key: Key, store, kya, audit, clock, user_key_of):
        self._key, self.store, self.kya = key, store, kya
        self.audit, self.clock, self.user_key_of = audit, clock, user_key_of

    def instruments(self, user: str) -> list[dict]:
        return self.store.all("SELECT id,type,description FROM instruments WHERE user=? ORDER BY id", user)

    def challenge(self) -> str:
        nonce, now = random_id(), self.clock()
        self.store.run("DELETE FROM nonces WHERE expires_at<=?", now)
        self.store.run("INSERT INTO nonces VALUES(?,?)", nonce, now + TOKEN_TTL)
        return nonce

    def usage(self, mandate_key: str) -> Usage:
        r = self.store.one(f"SELECT COALESCE(SUM(amount),0) t, COUNT(*) n, MAX(created_at) m FROM reservations WHERE mandate_key=? AND {_LIVE}",
                           mandate_key, self.clock())
        return Usage(r["t"], r["n"], r["m"])

    def authorize(self, mandate: str) -> str:
        """校验通过则返回支付令牌；失败抛出 MandateError，并附带签名的错误回执。"""
        try:
            # 校验与预占在同一事务内：并发请求不可能都看到“额度还没用”。
            with self.store.tx():
                token, info = self._authorize(mandate)
            self.audit.append("凭证提供方", "签发支付令牌", **info)
            return token
        except MandateError as e:
            e.receipt = sign_receipt(self._key, reference=sha256(mandate.rpartition("~~")[2]), iat=self.clock(), error=e, payment_id="")
            self.audit.append("凭证提供方", "拒绝支付授权", code=e.code, reason=str(e))
            raise

    def _authorize(self, mandate: str) -> tuple[str, dict]:
        now = self.clock()
        v = verify_mandate(mandate, "payment", aud=AUD, now=now, user_key_of=self.user_key_of)
        if not self.store.run("DELETE FROM nonces WHERE nonce=? AND expires_at>?", v.nonce, now):
            raise MandateError("invalid_credential", "nonce 无效或已使用（疑似重放）")
        check_amount(v.closed)
        agent = self.kya.require(v.agent)
        self._require_enabled(v.user, v.mandate_key)

        amount, instrument = v.closed["payment_amount"]["amount"], v.closed["payment_instrument"]["id"]
        if not self.store.one("SELECT 1 FROM instruments WHERE id=? AND user=?", instrument, v.user):
            raise MandateError("invalid_mandate", "支付工具不属于授权用户")
        txid = v.closed["transaction_id"]
        if self.store.one(f"SELECT 1 FROM reservations WHERE transaction_id=? AND {_LIVE}", txid, now):
            raise MandateError("invalid_mandate", "该订单已有生效的支付令牌")
        if v.mode == "autonomous":
            check_payment(v.open, v.closed, usage=self.usage(v.mandate_key), now=now)
            limit = AUTONOMOUS_LIMIT[agent["risk"]]
            if amount > limit:
                raise MandateError("unresolved_constraint", f"{yuan(amount)} 超过该智能体的自主支付限额 {yuan(limit)}，需用户本人确认")

        jti, exp = random_id(), now + TOKEN_TTL
        self.store.run("INSERT INTO reservations VALUES(?,?,?,?,?,?,?,'reserved',?,?)",
                       jti, v.mandate_key, v.user, agent["id"], txid, instrument, amount, now, exp)
        token = sign_jws({"typ": "payment-token+jwt", "kid": self._key.kid}, {
            "iss": self._key.kid, "aud": "processor", "jti": jti, "iat": now, "exp": exp, "mode": v.mode,
            "agent": {"id": agent["id"], "risk": agent["risk"], "filing_no": agent["filing_no"]},
            "payment_mandate": mandate}, self._key)
        return token, {"jti": jti, "user": v.user, "agent": agent["id"], "risk": agent["risk"], "mode": v.mode, "amount": amount}

    def _require_enabled(self, user: str, mandate_key: str | None) -> None:
        if not self.store.one("SELECT 1 FROM users WHERE kid=? AND agent_pay_enabled=1", user):
            raise MandateError("invalid_mandate", "用户已关闭智能体支付")
        if self.store.one("SELECT 1 FROM revocations WHERE mandate_key=?", mandate_key):
            raise MandateError("invalid_mandate", "授权已被用户撤销")

    def capture(self, jti: str) -> dict:
        """支付处理方扣款时调用，令牌只能兑付一次。"""
        with self.store.tx():
            r = self.store.one("SELECT * FROM reservations WHERE jti=?", jti)
            if not r or not self.store.run("UPDATE reservations SET status='captured' WHERE jti=? AND status='reserved' AND expires_at>?", jti, self.clock()):
                raise MandateError("invalid_mandate", "支付令牌已使用、已失效或已撤销")
            return dict(r)

    def release(self, jti: str) -> None:
        """释放预占额度。释放后令牌立即作废，因此可以安全地由任何一方触发。"""
        self.store.run("UPDATE reservations SET status='released' WHERE jti=? AND status='reserved'", jti)

    # 以下两个入口在真实系统中必须经过用户身份认证，且不能暴露给智能体。
    def revoke(self, user: str, mandate_key: str) -> None:
        with self.store.tx():
            self.store.run("INSERT OR IGNORE INTO revocations VALUES(?,?,?)", mandate_key, user, self.clock())
            self.store.run("UPDATE reservations SET status='released' WHERE mandate_key=? AND status='reserved'", mandate_key)
            self.audit.append("用户", "撤销授权", user=user, mandate=mandate_key)

    def set_enabled(self, user: str, enabled: bool) -> None:
        with self.store.tx():
            self.store.run("UPDATE users SET agent_pay_enabled=? WHERE kid=?", int(enabled), user)
            if not enabled:
                self.store.run("UPDATE reservations SET status='released' WHERE user=? AND status='reserved'", user)
            self.audit.append("用户", "开启智能体支付" if enabled else "关闭智能体支付", user=user)
