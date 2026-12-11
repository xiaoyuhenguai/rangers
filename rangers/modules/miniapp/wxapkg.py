"""wxapkg 解包: 原生二进制解析 + PC 微信 V1MM 加密解密。

未加密包格式 (大端):
    0xBE | index_len(u32) | body_len(u32) | 0xED | file_count(u32) | entries...
    entry: name_len(u32) | name(utf-8) | offset(u32) | size(u32)   # offset 绝对定位

加密包 (PC 微信缓存 V1MM): 前 6 字节 salt "V1MMWX"; 其后前 1024 字节
AES-128-CBC NoPadding (key = pbkdf2_hmac sha1("saltiest", salt, 1000, 16),
iv = b"the iv: 16 bytes"), 剩余部分与 255 字节 XOR key (同源 pbkdf2, dklen=255)
逐字节循环异或。解密后即为标准 wxapkg。
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

SALT_MAGIC = b"V1MMWX"
_KDF_PASSWORD = b"saltiest"
_IV = b"the iv: 16 bytes"
_CIPHER_LEN = 1024
_XOR_KEY_LEN = 255


def is_encrypted(data: bytes) -> bool:
    return data[:6] == SALT_MAGIC


def _decrypt_appid(data: bytes, appid: str) -> bytes:
    """微信 4.x: 密钥由 AppID 派生 (PBKDF2), 尾部用 AppID 倒数第 2 个字符单字节异或。

    与 3.x 的固定 salt 不同: password=AppID, salt="saltiest", dklen=32,
    AES-256-CBC 解前 1024 字节 (取前 1023, 末字节是填充), 其余按单字节 XOR。
    """
    from Crypto.Cipher import AES

    key = hashlib.pbkdf2_hmac("sha1", appid.encode("utf-8"), _KDF_PASSWORD, 1000, 32)
    cipher = AES.new(key, AES.MODE_CBC, _IV)
    head = cipher.decrypt(data[len(SALT_MAGIC):len(SALT_MAGIC) + _CIPHER_LEN])[:1023]
    xor_key = ord(appid[-2]) if len(appid) >= 2 else 0x66
    raw_tail = data[len(SALT_MAGIC) + _CIPHER_LEN:]
    # 逐字节 XOR 用大整数一次算完: 2.5MB 的包 Python 循环要几百毫秒, 这样是毫秒级
    mask = int.from_bytes(bytes([xor_key]) * len(raw_tail), "big")
    tail = (int.from_bytes(raw_tail, "big") ^ mask).to_bytes(len(raw_tail), "big")
    plain = head + tail
    if plain[:1] != b"\xbe":
        raise ValueError(f"解密失败: AppID 可能不对 ({appid})")
    return plain


def appid_in_path(path) -> str:
    """从 .../packages/<appid>/<ver>/__APP__.wxapkg 里认出 AppID。"""
    import re
    match = re.search(r"wx[a-f0-9]{16}", str(path).lower())
    return match.group(0) if match else ""


def decrypt(data: bytes, appid: str = "") -> bytes:
    """V1MM 加密包 → 原始 wxapkg; 未加密包原样返回。

    给了 appid 走微信 4.x 的派生; 没给就按 3.x 的固定 salt 试 (老包仍可解)。
    """
    if not is_encrypted(data):
        return data
    if appid:
        return _decrypt_appid(data, appid)
    try:
        from Crypto.Cipher import AES
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "加密 wxapkg 需要 pycryptodome — pip install pycryptodome") from exc

    salt = data[:6]
    rest = data[6:]
    key = hashlib.pbkdf2_hmac("sha1", _KDF_PASSWORD, salt, 1000, 16)
    cipher = AES.new(key, AES.MODE_CBC, _IV)
    enc_head = rest[:_CIPHER_LEN]
    # CBC 要求 16 字节对齐; 不足时补零解出头部即可 (截断包容错)
    if len(enc_head) % 16:
        enc_head = enc_head + b"\x00" * (16 - len(enc_head) % 16)
    head = cipher.decrypt(enc_head)[:min(_CIPHER_LEN, len(rest))]
    xor_key = hashlib.pbkdf2_hmac("sha1", _KDF_PASSWORD, salt, 1000, _XOR_KEY_LEN)
    tail = rest[_CIPHER_LEN:]
    body = bytes(b ^ xor_key[i % _XOR_KEY_LEN] for i, b in enumerate(tail))
    return head + body


def parse_index(data: bytes) -> list[dict]:
    """解析 wxapkg 文件索引 → [{name, offset, size}]。

    两种头部布局:
      3.x:  BE | index_len | body_len | ED | count      (ED 在 9, 条目从 14)
      4.x:  BE | reserved(4) | index_len | body_len | ED | count (ED 在 13, 条目从 18)
    """
    if len(data) < 18 or data[0] != 0xBE:
        raise ValueError("不是有效的 wxapkg 文件 (magic 校验失败)")
    if data[9] == 0xED:
        (count,) = struct.unpack_from(">I", data, 10)
        pos = 14
    elif data[13] == 0xED:
        (count,) = struct.unpack_from(">I", data, 14)
        pos = 18
    else:
        raise ValueError("不是有效的 wxapkg 文件 (magic 校验失败)")
    files: list[dict] = []
    for _ in range(count):
        if pos + 4 > len(data):
            break
        (name_len,) = struct.unpack_from(">I", data, pos)
        pos += 4
        name = data[pos:pos + name_len].decode("utf-8", "replace")
        pos += name_len
        offset, size = struct.unpack_from(">II", data, pos)
        pos += 8
        # zip-slip 防护: 去掉绝对前缀与 ..
        clean = name.lstrip("/\\").replace("\\", "/")
        if not clean or ".." in clean.split("/"):
            continue
        files.append({"name": clean, "offset": offset, "size": size})
    return files


def load_pkg(path: Path, appid: str = "") -> tuple[bytes, list[dict]]:
    """读 wxapkg (自动识别加密) → (解密后数据, 文件索引)。

    AppID 优先用调用方给的; 否则从路径 (`packages/<appid>/<ver>/`) 里认。
    """
    data = Path(path).read_bytes()
    plain = decrypt(data, appid or appid_in_path(path))
    return plain, parse_index(plain)


def extract_files(data: bytes, files: list[dict], out_dir: Path) -> list[Path]:
    """按索引把文件写到 out_dir, 返回写入路径列表。"""
    written: list[Path] = []
    for f in files:
        blob = data[f["offset"]:f["offset"] + f["size"]]
        if not blob and f["size"]:
            continue
        target = out_dir / f["name"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        written.append(target)
    return written


def read_entry(data: bytes, files: list[dict], name: str) -> bytes | None:
    """从索引中读单个文件内容 (如 app-config.json)。"""
    for f in files:
        if f["name"] == name:
            return data[f["offset"]:f["offset"] + f["size"]]
    return None
