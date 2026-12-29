"""命令行演示：python -m agentpay.demo"""
from . import attacks
from .platform import Platform


def main() -> None:
    p = Platform()

    def ask(text):
        print(f"\n用户：{text}")
        draft = p.propose(text)
        print("  可信界面展示：")
        for line in draft["terms"]:
            print("   ", line)
        r = p.authorize(draft["id"])
        print(f"  → [{r['status']}] {r['message']}")
        return r

    print("=== 1. 用户离场，智能体自主支付 ===")
    ask("帮我买一双跑鞋，不超过 800 元")

    print("\n=== 2. 超过自主限额，转用户本人确认 ===")
    r = ask("买一台笔记本，不超过 6000 元")
    r = p.decide(r["task"], True)
    print(f"  → [{r['status']}] {r['message']}")

    print("\n=== 3. 周期授权 ===")
    task = ask(attacks.COFFEE)["task"]
    for days, label in ((0, "同一周再买"), (7, "一周后"), (7, "两周后")):
        p.clock.advance(days)
        r = p.run(task)
        print(f"  {label} → [{r['status']}] {r['message']}")
        if r["status"] == "pending":
            p.decide(task, False)

    print("\n=== 4. 争议举证（仅用公钥复核第一笔） ===")
    first = p.store.one("SELECT id FROM payments ORDER BY rowid LIMIT 1")["id"]
    for line in p.verify_evidence(first):
        print("  ✓", line)
    p.processor.refund(first, "七天无理由")
    print("  已退款，余额 ¥%.2f" % (p.ledger.balance("user:card-6688") / 100))
    print(f"  账本借贷平衡：{p.ledger.total() == 0}；审计链完整：{p.audit.verify()}")

    print("\n=== 5. 攻击演练：智能体被完全控制 ===")
    for name in attacks.SCENARIOS:
        r = attacks.run(name)
        print(f"  {'已拦截' if r['blocked'] else '未拦截！'}  {r['title']} — {r['reason']}")


if __name__ == "__main__":
    main()
