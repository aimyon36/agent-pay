"""ES256 JWS、base64url、JWK 基础工具。"""
import base64
import hashlib
import json
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature


class MandateError(Exception):
    """code 取值为 AP2 定义的 invalid_credential / unresolved_constraint / invalid_mandate。"""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.receipt: str | None = None


def invalid_credential(message: str) -> MandateError:
    return MandateError("invalid_credential", message)


def b64u(data: bytes | str) -> str:
    raw = data.encode() if isinstance(data, str) else data
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode(text: str) -> bytes:
    """严格解码：拒绝非规范编码，避免同一内容出现多种字符串表示。"""
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as e:
        raise invalid_credential("base64url 解码失败") from e
    if b64u(raw) != text:
        raise invalid_credential("base64url 编码不规范")
    return raw


def dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def canonical(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _unique(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _no_constant(name):
    raise ValueError(name)


def decode_json(text: str):
    try:
        return json.loads(decode(text), object_pairs_hook=_unique, parse_constant=_no_constant)
    except (ValueError, RecursionError) as e:
        raise invalid_credential("无法解析 JSON") from e


def sha256(text: str) -> str:
    return b64u(hashlib.sha256(text.encode()).digest())


def random_id(size: int = 16) -> str:
    return secrets.token_urlsafe(size)


@dataclass(frozen=True)
class Key:
    kid: str
    private: ec.EllipticCurvePrivateKey

    @property
    def jwk(self) -> dict:
        n = self.private.public_key().public_numbers()
        return {"kty": "EC", "crv": "P-256", "x": b64u(n.x.to_bytes(32)), "y": b64u(n.y.to_bytes(32))}

    def __repr__(self) -> str:  # 避免私钥对象进入日志
        return f"Key({self.kid})"


def generate_key(kid: str) -> Key:
    return Key(kid, ec.generate_private_key(ec.SECP256R1()))


def thumbprint(jwk: dict) -> str:
    """RFC 7638 指纹，用于把 cnf 公钥映射到已登记的智能体。"""
    return sha256(canonical({k: jwk[k] for k in ("crv", "kty", "x", "y")}))


def sign_jws(header: dict, payload: dict, key: Key) -> str:
    signing_input = f"{b64u(dumps({'alg': 'ES256', **header}))}.{b64u(dumps(payload))}"
    r, s = decode_dss_signature(key.private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64u(r.to_bytes(32) + s.to_bytes(32))}"


def parse_jws(jws: str) -> tuple[dict, dict]:
    parts = jws.split(".")
    if len(parts) != 3:
        raise invalid_credential("JWS 必须有三段")
    header, payload = decode_json(parts[0]), decode_json(parts[1])
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise invalid_credential("JWS 内容必须是对象")
    return header, payload


def signing_input(jws: str) -> str:
    return jws.rsplit(".", 1)[0]


def verify_jws(jws: str, jwk: dict | None) -> dict:
    header, payload = parse_jws(jws)
    # 算法写死，不信任头部声明（防 alg=none / 算法混淆）。
    if header.get("alg") != "ES256":
        raise invalid_credential("只接受 ES256")
    sig = decode(jws.rsplit(".", 1)[1])
    try:
        if jwk["kty"] != "EC" or jwk["crv"] != "P-256" or len(sig) != 64:
            raise ValueError("unsupported key or signature")
        x, y = (int.from_bytes(decode(jwk[k])) for k in ("x", "y"))
        public = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        der = encode_dss_signature(int.from_bytes(sig[:32]), int.from_bytes(sig[32:]))
        public.verify(der, signing_input(jws).encode(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, KeyError, TypeError) as e:
        raise invalid_credential("签名验证失败") from e
    return payload
