"""AP2 约束评估。全部是确定性代码；不认识的约束一律判失败。"""
import math
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from .jose import MandateError

CN = timezone(timedelta(hours=8))  # 日/周/月边界按北京时间计算
EXPONENT = {"CNY": 2, "USD": 2, "EUR": 2, "HKD": 2, "JPY": 0, "KRW": 0}


@dataclass(frozen=True)
class Usage:
    total: int = 0
    count: int = 0
    last_used: int | None = None


def _fail(message: str) -> MandateError:
    return MandateError("unresolved_constraint", message)


def to_minor(major, currency: str) -> int:
    """budget.max 在 AP2 官方 SDK 中按主单位（元）处理，而 amount_range 是最小单位（分）。"""
    if currency not in EXPONENT:
        raise _fail(f"不支持的币种 {currency}")
    return int(Decimal(str(major)).scaleb(EXPONENT[currency]))


def yuan(minor: int) -> str:
    return f"¥{Decimal(minor) / 100:,.2f}"


def same_merchant(a: dict, b: dict) -> bool:
    if a.get("id") and b.get("id"):
        return a["id"] == b["id"]
    return bool(a.get("name") and a.get("website")) and (a["name"], a["website"]) == (b.get("name"), b.get("website"))


def period_start(now: int, frequency: str) -> float:
    """当前周期起点；上一次使用必须早于它。"""
    if frequency == "ON_DEMAND":
        return math.inf
    if frequency == "BIWEEKLY":
        return now - 14 * 86400 + 1
    day = datetime.fromtimestamp(now, CN).replace(hour=0, minute=0, second=0, microsecond=0)
    starts = {
        "DAILY": day,
        "WEEKLY": day - timedelta(days=day.weekday()),
        "MONTHLY": day.replace(day=1),
        "QUARTERLY": day.replace(month=(day.month - 1) // 3 * 3 + 1, day=1),
        "ANNUALLY": day.replace(month=1, day=1),
    }
    if frequency not in starts:
        raise _fail(f"未知频率 {frequency}")
    return starts[frequency].timestamp()


def _when(text: str) -> float:
    dt = datetime.fromisoformat(text)
    return (dt if dt.tzinfo else dt.replace(tzinfo=CN)).timestamp()


def _violations(c: dict, closed: dict, usage: Usage | None, now: int, checkout_ref: str | None):
    amount, currency = closed["payment_amount"]["amount"], closed["payment_amount"]["currency"]
    match c["type"]:
        case "payment.amount_range":
            if currency != c["currency"]:
                yield f"币种 {currency} 与授权 {c['currency']} 不符"
            if amount > c["max"]:
                yield f"金额 {yuan(amount)} 超过单笔上限 {yuan(c['max'])}"
            if amount < c.get("min", 0):
                yield f"金额 {yuan(amount)} 低于下限 {yuan(c['min'])}"
        case "payment.allowed_payees":
            if not any(same_merchant(m, closed["payee"]) for m in c["allowed"]):
                yield f"收款方 {closed['payee'].get('name')} 不在授权名单"
        case "payment.allowed_payment_instruments":
            if not any(i["id"] == closed["payment_instrument"]["id"] for i in c["allowed"]):
                yield "支付工具未获授权"
        case "payment.allowed_pisps":
            if closed.get("pisp") is None or closed["pisp"] not in c["allowed"]:
                yield "支付发起机构未获授权"
        case "payment.budget":
            limit = to_minor(c["max"], c["currency"])
            if currency != c["currency"]:
                yield "预算币种不符"
            if usage and usage.total + amount > limit:
                yield f"累计 {yuan(usage.total + amount)} 超过总预算 {yuan(limit)}"
        case "payment.agent_recurrence":
            start = period_start(now, c["frequency"])
            if usage and c.get("max_occurrences") is not None and usage.count >= c["max_occurrences"]:
                yield f"已达最多 {c['max_occurrences']} 次"
            if usage and usage.last_used is not None and usage.last_used >= start:
                yield f"本周期（{c['frequency']}）已支付过"
        case "payment.execution_date":
            at = _when(closed["execution_date"]) if closed.get("execution_date") else now
            if c.get("not_before") and at < _when(c["not_before"]):
                yield "早于允许的执行时间"
            if c.get("not_after") and at > _when(c["not_after"]):
                yield "晚于允许的执行时间"
        case "payment.reference":
            # 凭证提供方看不到购物授权（checkout_ref=None），由支付处理方做权威校验。
            if checkout_ref is not None and checkout_ref != c["conditional_transaction_id"]:
                yield "支付授权与购物授权不是同一组"
        case other:
            raise _fail(f"未知约束 {other}")


def check_amount(closed: dict) -> None:
    amount = closed.get("payment_amount") or {}
    if type(amount.get("amount")) is not int or amount["amount"] <= 0:
        raise MandateError("invalid_mandate", "金额必须是正整数（最小货币单位）")


def check_payment(opened: dict, closed: dict, *, usage: Usage | None, now: int, checkout_ref: str | None = None) -> None:
    """usage=None 表示额度已由凭证提供方预占，此处不重复评估。"""
    check_amount(closed)
    try:
        constraints = opened["constraints"]
        types = {c["type"] for c in constraints}
        required = {"payment.amount_range", "payment.reference"}
        if "payment.agent_recurrence" in types:
            required.add("payment.budget")
        if missing := required - types:
            raise _fail(f"缺少必需约束 {', '.join(sorted(missing))}")
        found = [v for c in constraints for v in _violations(c, closed, usage, now, checkout_ref)]
    except (KeyError, TypeError, ValueError, AttributeError, ArithmeticError) as e:
        raise _fail("约束或交易字段格式错误") from e
    # 未声明可重复使用的授权只能用一次。
    if usage and usage.count and "payment.agent_recurrence" not in types:
        found.append("一次性授权已使用")
    if found:
        raise _fail("；".join(found))


def check_checkout(opened: dict, checkout: dict) -> None:
    found = []
    try:
        if not any(c["type"] == "checkout.line_items" for c in opened["constraints"]):
            raise _fail("购物授权缺少商品约束")
        for c in opened["constraints"]:
            match c["type"]:
                case "checkout.allowed_merchants":
                    if not any(same_merchant(m, checkout["merchant"]) for m in c["allowed"]):
                        found.append(f"商户 {checkout['merchant']['name']} 不在授权名单")
                case "checkout.line_items":
                    if not line_items_match(c["items"], checkout["line_items"]):
                        titles = "、".join(x["product"]["title"] for x in checkout["line_items"])
                        found.append(f"购物车商品与授权不符：{titles}")
                case other:
                    raise _fail(f"未知约束 {other}")
    except (KeyError, TypeError, AttributeError) as e:
        raise _fail("约束或购物车格式错误") from e
    if found:
        raise _fail("；".join(found))


def line_items_match(rules: list[dict], lines: list[dict]) -> bool:
    """规范建议的最大流判定：约束侧总量 = 购物车总量 = 最大流。"""
    quantities = [x["quantity"] for x in [*rules, *lines]]
    if not rules or not lines or any(type(q) is not int or q <= 0 for q in quantities):
        return False
    cart = Counter()
    for line in lines:
        cart[line["product"]["id"]] += line["quantity"]
    total = sum(r["quantity"] for r in rules)
    if total != sum(cart.values()):
        return False

    cap: dict = {"S": {}, "T": {}}
    for i, rule in enumerate(rules):
        cap["S"][("r", i)] = rule["quantity"]
        allowed = {a["id"] for a in rule["acceptable_items"]}
        cap[("r", i)] = {("p", pid): total for pid in cart if pid in allowed}
    for pid, qty in cart.items():
        cap[("p", pid)] = {"T": qty}

    flow = 0
    while True:
        prev, queue = {"S": None}, deque(["S"])
        while queue and "T" not in prev:
            u = queue.popleft()
            for v, c in cap[u].items():
                if c > 0 and v not in prev:
                    prev[v] = u
                    queue.append(v)
        if "T" not in prev:
            return flow == total
        path, v = [], "T"
        while prev[v] is not None:
            path.append((prev[v], v))
            v = prev[v]
        push = min(cap[u][v] for u, v in path)
        for u, v in path:
            cap[u][v] -= push
            cap[v][u] = cap[v].get(u, 0) + push
        flow += push
