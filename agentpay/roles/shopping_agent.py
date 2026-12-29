"""购物智能体：在威胁模型中视为不可信。它持有自己的私钥，但拿不到用户私钥。

意图解析用的是规则，便于离线复现；可换成任意 LLM，因为安全性不依赖它的判断是否正确。
"""
import re

from ..ap2.jose import Key, MandateError, parse_jws, sha256
from ..ap2.mandates import VCT, sign_closed
from ..ap2.sdjwt import redact

FREQ = {"每天": "DAILY", "每周": "WEEKLY", "每月": "MONTHLY"}
CN_NUM = {"一": 1, "两": 2, "二": 2, "三": 3, "四": 4, "五": 5}


class ShoppingAgent:
    def __init__(self, key: Key, merchants: dict, cp, clock):
        self._key, self.merchants, self.cp, self.clock = key, merchants, cp, clock

    @property
    def jwk(self) -> dict:
        return self._key.jwk

    def propose(self, text: str, user: str) -> dict:
        """把自然语言变成结构化的授权草案，交给可信界面由用户确认。"""
        found = [(m, p) for m in self.merchants.values() for p in m.catalog.values() if any(t in text for t in p["tags"])]
        if not found:
            raise ValueError("没有找到匹配的商品，试试：跑鞋、咖啡豆、耳机、笔记本")
        budget = re.search(r"总(?:预算|额|共)\D{0,4}(\d+(?:\.\d{1,2})?)", text)
        rest = text.replace(budget.group(0), "") if budget else text
        cap = re.search(r"(\d+(?:\.\d{1,2})?)\s*(?:元|块)", rest)
        if not cap:
            raise ValueError("请说明单笔金额上限，例如“不超过 800 元”")
        qty = re.search(r"(\d+|[一两二三四五])\s*(?:双|包|台|副|件|袋)", rest)
        quantity = int(CN_NUM.get(qty.group(1), 0) or qty.group(1)) if qty else 1
        max_amount = round(float(cap.group(1)) * 100)
        proposal = {
            "items": [{"quantity": quantity, "acceptable_items": [{"id": p["id"], "title": p["title"]} for _, p in found]}],
            "merchants": list({m.info["id"]: m.info for m, _ in found}.values()),
            "max_amount": max_amount, "instrument": self.cp.instruments(user)[0], "valid_days": 7,
        }
        if freq := next((v for k, v in FREQ.items() if k in text), None):
            times = re.search(r"(\d+)\s*次", text)
            n = int(times.group(1)) if times else 4
            proposal |= {"frequency": freq, "max_occurrences": n, "valid_days": 90,
                         "budget": float(budget.group(1)) if budget else max_amount * n / 100}
        return proposal

    def shop(self, proposal: dict) -> tuple:
        """在授权商户中找最便宜的可选商品并下单。"""
        item = proposal["items"][0]
        allowed = {a["id"] for a in item["acceptable_items"]}
        offers = [(p["price"], m.info["id"], p["id"]) for m in self.merchants.values() if m.info in proposal["merchants"]
                  for p in m.catalog.values() if p["id"] in allowed and p["stock"] >= item["quantity"]]
        if not offers:
            raise ValueError("授权范围内的商品已售罄")
        _, merchant_id, product_id = min(offers)
        merchant = self.merchants[merchant_id]
        return merchant, merchant.create_checkout([{"id": product_id, "quantity": item["quantity"]}])

    def sign_payment(self, mandate: dict, checkout_jwt: str, instrument: dict, **override) -> str:
        c = parse_jws(checkout_jwt)[1]
        content = {"vct": VCT["payment"][1], "transaction_id": sha256(checkout_jwt), "payee": c["merchant"],
                   "payment_amount": {"amount": c["total"], "currency": c["currency"]}, "payment_instrument": instrument, **override}
        # 最小披露：只透露与本单有关的商户和支付工具。
        shown = redact(mandate["payment"], lambda v: "vct" in v or v.get("id") in (content["payee"]["id"], instrument["id"]))
        return sign_closed(shown, content, self._key, aud="credential-provider", nonce=self.cp.challenge(), iat=self.clock())

    def sign_checkout(self, mandate: dict, order: dict) -> str:
        c = parse_jws(order["checkout_jwt"])[1]
        visible = {c["merchant"]["id"], *(i["product"]["id"] for i in c["line_items"])}
        shown = redact(mandate["checkout"], lambda v: "vct" in v or v.get("id") in visible)
        content = {"vct": VCT["checkout"][1], "checkout_jwt": order["checkout_jwt"], "checkout_hash": sha256(order["checkout_jwt"])}
        return sign_closed(shown, content, self._key, aud=c["merchant"]["id"], nonce=order["nonce"], iat=self.clock())

    def submit(self, merchant, order: dict, checkout_mandate: str, payment_mandate: str) -> dict:
        token = self.cp.authorize(payment_mandate)
        try:
            return merchant.complete(order["order_id"], checkout_mandate, token)
        except MandateError:
            self.cp.release(parse_jws(token)[1]["jti"])
            raise

    def buy(self, mandate: dict, merchant, order: dict, instrument: dict) -> dict:
        return self.submit(merchant, order, self.sign_checkout(mandate, order), self.sign_payment(mandate, order["checkout_jwt"], instrument))
