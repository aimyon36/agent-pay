"""AP2 v0.2 Mandate：open（用户签、带约束）→ closed（智能体签、绑定单笔交易）。"""
from dataclasses import dataclass

from .jose import (Key, MandateError, canonical, invalid_credential, sha256, sign_jws, signing_input, thumbprint,
                   verify_jws)
from .sdjwt import SD, issue, parse, resolve

VCT = {
    "checkout": ("mandate.checkout.open.1", "mandate.checkout.1"),
    "payment": ("mandate.payment.open.1", "mandate.payment.1"),
}
SKEW = 60
USER_TYP, AGENT_TYP = "dc+sd-jwt", "kb+sd-jwt"


@dataclass(frozen=True)
class Verified:
    mode: str  # autonomous（人不在场）| direct（人在场）
    user: str
    open: dict | None
    closed: dict
    agent: str | None  # 智能体公钥指纹
    mandate_key: str | None
    open_reference: str | None
    reference: str
    nonce: str | None


def sign_open(content: dict, user_key: Key) -> str:
    """用户在可信界面签发开放授权。"""
    return issue({"typ": USER_TYP, "kid": user_key.kid}, {"delegate_payload": [SD(content)]}, user_key)


def sign_closed(open_token: str, content: dict, agent_key: Key, *, aud: str, nonce: str, iat: int) -> str:
    """智能体用 cnf 绑定的私钥为一笔交易签发 closed mandate，返回完整链。"""
    claims = {"delegate_payload": [SD(content)], "iat": iat, "aud": aud, "nonce": nonce, "sd_hash": sha256(open_token)}
    return f"{open_token}~{issue({'typ': AGENT_TYP}, claims, agent_key)}"


def sign_direct(content: dict, user_key: Key, *, aud: str, nonce: str, iat: int) -> str:
    """人在场模式：用户直接签 closed mandate。"""
    claims = {"delegate_payload": [SD(content)], "iat": iat, "aud": aud, "nonce": nonce}
    return issue({"typ": USER_TYP, "kid": user_key.kid}, claims, user_key)


def open_reference(open_token: str) -> str:
    """开放授权的引用值：只对用户签名的 JWT 取哈希，不含披露项，裁剪披露后仍然稳定。"""
    return sha256(open_token.split("~")[0])


def mandate_key(open_token: str) -> str:
    """额度累计用的键，只对「头.载荷」取哈希。

    ECDSA 签名可延展：(r, s) 与 (r, n-s) 都能通过验签。若把签名算进去，
    智能体就能造出一份“新”授权，让已用额度清零。
    """
    return sha256(signing_input(open_token.split("~")[0]))


def _check_time(claims: dict, now: int, label: str) -> None:
    exp, iat = claims.get("exp"), claims.get("iat")
    if exp is not None and not (type(exp) is int and now < exp):
        raise MandateError("invalid_mandate", f"{label}已过期")
    if iat is not None and not (type(iat) is int and iat <= now + SKEW):
        raise invalid_credential(f"{label}签发时间无效")


def _single(claims: dict) -> dict:
    items = claims.get("delegate_payload")
    if not isinstance(items, list) or len(items) != 1 or not isinstance(items[0], dict):
        raise invalid_credential("delegate_payload 必须恰好一项")
    return items[0]


def verify_mandate(token: str, kind: str, *, aud: str, now: int, user_key_of) -> Verified:
    """验证授权链的签名、绑定关系与时效。nonce 是否有效、约束是否满足由调用方判断。"""
    head, sep, tail = token.partition("~~")
    open_token, closed_token = (head + "~", tail) if sep else (None, token)
    open_vct, closed_vct = VCT[kind]

    root = parse(open_token or closed_token)
    user = root.header.get("kid")
    if root.header.get("typ") != USER_TYP:
        raise invalid_credential("授权凭证类型错误")
    user_jwk = user_key_of(user)
    if not user_jwk:
        raise invalid_credential("授权签发者不受信任")
    verify_jws(root.jwt, user_jwk)
    binding = resolve(root)

    opened = None
    if open_token:
        opened = _single(binding)
        if opened.get("vct") != open_vct:
            raise invalid_credential("开放授权类型不匹配")
        if opened.get("exp") is None:
            raise MandateError("invalid_mandate", "开放授权必须有有效期")
        _check_time(opened, now, "授权")
        closed_parsed = parse(closed_token)
        if closed_parsed.header.get("typ") != AGENT_TYP:
            raise invalid_credential("交易凭证类型错误")
        verify_jws(closed_parsed.jwt, (opened.get("cnf") or {}).get("jwk"))
        binding = resolve(closed_parsed)
        if binding.get("sd_hash") != sha256(open_token):
            raise invalid_credential("sd_hash 与开放授权不匹配")

    closed = _single(binding)
    if closed.get("vct") != closed_vct:
        raise invalid_credential("交易授权类型不匹配")
    _check_time(binding, now, "凭证")
    _check_time(closed, now, "交易授权")
    if binding.get("aud") != aud:
        raise invalid_credential("aud 不匹配")

    # 开放授权中预先写死的字段，closed 必须原样保留。
    for k, v in (opened or {}).items():
        if k not in ("vct", "constraints", "cnf", "iat", "exp") and canonical(v) != canonical(closed.get(k)):
            raise MandateError("invalid_mandate", f"预设字段 {k} 被改动")

    cnf = (opened or closed).get("cnf")
    return Verified(
        mode="autonomous" if opened else "direct",
        user=user, open=opened, closed=closed,
        agent=thumbprint(cnf["jwk"]) if cnf else None,
        mandate_key=mandate_key(open_token) if open_token else None,
        open_reference=open_reference(open_token) if open_token else None,
        reference=sha256(closed_token),
        nonce=binding.get("nonce"),
    )


def sign_receipt(key: Key, *, reference: str, iat: int, error: MandateError | None = None, **extra) -> str:
    """AP2 回执：由验证方签名的 JWT。"""
    body = {"status": "Success"}
    if error:
        body = {"status": "Error", "error": error.code, "error_description": str(error)}
    return sign_jws({"typ": "JWT", "kid": key.kid}, {**body, "iss": key.kid, "iat": iat, "reference": reference, **extra}, key)
