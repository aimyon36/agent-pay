"""SD-JWT（RFC 9901）最小实现：签发、选择性披露、解析。"""
from dataclasses import dataclass

from .jose import Key, b64u, decode_json, dumps, invalid_credential, parse_jws, random_id, sha256, sign_jws


@dataclass(frozen=True)
class SD:
    """标记某个数组元素或对象属性可以选择性披露。"""

    value: object


@dataclass(frozen=True)
class Parsed:
    jwt: str
    disclosures: list[str]
    header: dict
    payload: dict


def issue(header: dict, claims: dict, key: Key) -> str:
    disclosures: list[str] = []

    def add(parts: list) -> str:
        text = b64u(dumps(parts))
        disclosures.append(text)
        return sha256(text)

    def walk(node):
        if isinstance(node, list):
            return [{"...": add([random_id(), walk(v.value)])} if isinstance(v, SD) else walk(v) for v in node]
        if isinstance(node, dict):
            hidden = sorted(add([random_id(), k, walk(v.value)]) for k, v in node.items() if isinstance(v, SD))
            shown = {k: walk(v) for k, v in node.items() if not isinstance(v, SD)}
            return {"_sd": hidden, **shown} if hidden else shown
        return node

    payload = {**walk(claims), "_sd_alg": "sha-256"}
    return "~".join([sign_jws(header, payload, key), *disclosures, ""])


def parse(token: str) -> Parsed:
    parts = token.split("~")
    if len(parts) < 2 or parts[-1] or not all(parts[:-1]):
        raise invalid_credential("SD-JWT 格式错误")
    header, payload = parse_jws(parts[0])
    return Parsed(parts[0], parts[1:-1], header, payload)


def resolve(parsed: Parsed) -> dict:
    """把披露项还原进 payload。未被引用、重复引用的披露项一律拒绝（RFC 9901 §7.1）。"""
    if parsed.payload.get("_sd_alg", "sha-256") != "sha-256":
        raise invalid_credential("只支持 sha-256")
    table = {}
    for d in parsed.disclosures:
        value = decode_json(d)
        if not isinstance(value, list) or len(value) not in (2, 3):
            raise invalid_credential("披露项格式错误")
        table[sha256(d)] = value
    if len(table) != len(parsed.disclosures):
        raise invalid_credential("披露项重复")
    seen: set[str] = set()

    def take(digest, size: int):
        if not isinstance(digest, str) or digest in seen:
            raise invalid_credential("摘要无效或重复")
        seen.add(digest)
        value = table.get(digest)
        if value is not None and len(value) != size:
            raise invalid_credential("披露项类型不匹配")
        return value

    def walk(node, name=None):
        if isinstance(node, list):
            out = []
            for item in node:
                if isinstance(item, dict) and "..." in item:
                    if len(item) != 1:
                        raise invalid_credential("数组占位符格式错误")
                    found = take(item["..."], 2)
                    if found:
                        out.append(walk(found[1]))
                    elif name in ("constraints", "delegate_payload"):
                        # 约束被隐藏时必须失败，否则智能体可以藏起对自己不利的限制。
                        raise invalid_credential(f"{name} 中有未披露内容")
                else:
                    out.append(walk(item))
            return out
        if isinstance(node, dict):
            out = {k: walk(v, k) for k, v in node.items() if k != "_sd"}
            digests = node.get("_sd", [])
            if not isinstance(digests, list):
                raise invalid_credential("_sd 必须是数组")
            for digest in digests:
                found = take(digest, 3)
                if not found:
                    continue
                _, key, value = found
                if not isinstance(key, str) or key in ("_sd", "...") or key in out:
                    raise invalid_credential("披露的属性名冲突")
                out[key] = walk(value, key)
            return out
        return node

    claims = walk(parsed.payload)
    if set(table) - seen:
        raise invalid_credential("存在未被引用的披露项")
    claims.pop("_sd_alg", None)
    return claims


def redact(token: str, keep) -> str:
    """生成只包含部分披露项的副本；keep 接收披露的值，返回是否保留。"""
    p = parse(token)
    return "~".join([p.jwt, *(d for d in p.disclosures if keep(decode_json(d)[-1])), ""])
