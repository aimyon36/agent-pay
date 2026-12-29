"""本地演示服务：python -m agentpay.server [端口]。只监听 127.0.0.1，没有登录，不可直接用于生产。"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import attacks
from .ap2.jose import MandateError
from .platform import Platform

PAGE = Path(__file__).parent.parent / "web" / "index.html"


def text(body: dict, name: str) -> str:
    value = body.get(name)
    if not isinstance(value, str) or not 0 < len(value) <= 500:
        raise ValueError(f"缺少参数 {name}")
    return value


ROUTES = {
    "/api/propose": lambda p, b: p.propose(text(b, "text")),
    "/api/authorize": lambda p, b: p.authorize(text(b, "id")),
    "/api/run": lambda p, b: p.run(text(b, "id")),
    "/api/decide": lambda p, b: p.decide(text(b, "id"), b.get("approved") is True),
    "/api/revoke": lambda p, b: p.revoke(text(b, "id")),
    "/api/enabled": lambda p, b: p.set_enabled(b.get("enabled") is True),
    "/api/advance": lambda p, b: p.clock.advance(7),
    "/api/refund": lambda p, b: p.processor.refund(text(b, "id"), "用户申请"),
    "/api/evidence": lambda p, b: p.verify_evidence(text(b, "id")),
    "/api/attacks": lambda p, b: [attacks.run(n) for n in attacks.SCENARIOS],
}


def make_server(platform: Platform, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def reply(self, status: int, body: bytes, kind: str = "application/json") -> None:
            self.send_response(status)
            self.send_header("Content-Type", f"{kind}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def json(self, status: int, value) -> None:
            self.reply(status, json.dumps(value, ensure_ascii=False).encode())

        def local(self) -> bool:
            # 防 DNS 重绑定：只接受本机主机名。
            if self.headers.get("Host", "").rsplit(":", 1)[0] in ("127.0.0.1", "localhost"):
                return True
            self.json(403, {"error": "仅限本机访问"})
            return False

        def do_GET(self):
            if not self.local():
                return
            if self.path == "/":
                self.reply(200, PAGE.read_bytes(), "text/html")
            elif self.path == "/api/state":
                with platform.lock:
                    self.json(200, platform.state())
            else:
                self.json(404, {"error": "不存在"})

        def do_POST(self):
            if not self.local():
                return
            # 要求 JSON 类型，使跨站表单无法直接提交。
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self.json(415, {"error": "需要 application/json"})
            route = ROUTES.get(self.path)
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 <= size <= 10_000:
                    raise ValueError("请求过大")
                body = json.loads(self.rfile.read(size) or b"{}")
                if not route or not isinstance(body, dict):
                    return self.json(404, {"error": "不存在"})
                with platform.lock:
                    self.json(200, {"result": route(platform, body)})
            except (ValueError, MandateError) as e:
                self.json(400, {"error": str(e)})

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    print(f"智能体支付演示：http://127.0.0.1:{port}")
    try:
        make_server(Platform(), port).serve_forever()
    except KeyboardInterrupt:
        pass
