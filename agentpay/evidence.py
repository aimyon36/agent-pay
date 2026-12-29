"""争议举证：按 AP2「Verification: Dispute」一节，仅凭公钥离线复核整笔交易。"""
from .ap2.constraints import check_checkout, check_payment
from .ap2.jose import MandateError, sha256, verify_jws
from .ap2.mandates import verify_mandate


def collect(store, payment_id: str) -> dict:
    p = store.one("SELECT * FROM payments WHERE id=?", payment_id)
    if not p:
        raise ValueError("支付不存在")
    c = store.one("SELECT * FROM checkouts WHERE id=?", p["checkout_id"])
    return {"payment_mandate": p["mandate"], "payment_receipt": p["receipt"],
            "checkout_mandate": c["mandate"], "checkout_receipt": c["receipt"]}


def verify(bundle: dict, *, user_key_of, merchant_keys: dict, processor_jwk: dict) -> list[str]:
    """逐项通过则返回结论列表，任何一项不符抛出 MandateError。"""
    def need(ok: bool, message: str) -> None:
        if not ok:
            raise MandateError("invalid_credential", message)

    pr = verify_jws(bundle["payment_receipt"], processor_jwk)
    at = pr["iat"]
    pv = verify_mandate(bundle["payment_mandate"], "payment", aud="credential-provider", now=at, user_key_of=user_key_of)
    merchant_id = pv.closed["payee"]["id"]
    cr = verify_jws(bundle["checkout_receipt"], merchant_keys.get(merchant_id))
    cv = verify_mandate(bundle["checkout_mandate"], "checkout", aud=merchant_id, now=at, user_key_of=user_key_of)
    checkout = verify_jws(cv.closed["checkout_jwt"], merchant_keys.get(merchant_id))
    done = ["用户、智能体、商户、支付处理方签名均有效"]

    digest = sha256(cv.closed["checkout_jwt"])
    need(digest == cv.closed["checkout_hash"] == pv.closed["transaction_id"], "订单与支付未绑定")
    need(pv.closed["payment_amount"] == {"amount": checkout["total"], "currency": checkout["currency"]}, "金额不一致")
    done.append("订单哈希与支付授权一致，金额一致")

    need(pr["status"] == cr["status"] == "Success", "回执不是成功状态")
    need(pr["reference"] == pv.reference and cr["reference"] == cv.reference, "回执与授权不对应")
    done.append("两张回执分别对应两张授权")

    need(pv.user == cv.user, "两张授权不属于同一用户")
    if pv.open:
        need(cv.open is not None, "缺少对应的购物授权")
        check_payment(pv.open, pv.closed, usage=None, now=at, checkout_ref=cv.open_reference)
        check_checkout(cv.open, checkout)
        done.append("交易符合用户预先授权的约束（累计额度需结合凭证提供方记录）")
    else:
        done.append("用户本人逐笔确认了该交易")
    return done
