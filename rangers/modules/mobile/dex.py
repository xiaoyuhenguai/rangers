"""Dex 字符串表原生提取 (MUTF-8)。

Dex 头 (小端): magic "dex\\n035\\0" 等, string_ids_size@0x38, string_ids_off@0x3C;
string_id_item 是指向 string_data_item 的 u32 偏移; string_data_item =
uleb128 utf16_size + MUTF-8 字节 + NUL。MUTF-8 与 UTF-8 基本兼容 (仅 NUL 与
代理对编码不同), 用 errors=replace 解码足够做字符串情报。
"""
from __future__ import annotations

import struct

MAGIC = b"dex\n"


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def extract_strings(data: bytes, cap: int = 200_000) -> list[str]:
    """从 dex 镜像提取全部字符串表条目; 非法数据返回空表。"""
    if len(data) < 0x40 or not data.startswith(MAGIC):
        return []
    string_count, strings_off = struct.unpack_from("<II", data, 0x38)
    if not (0 < string_count < 5_000_000) or strings_off + 4 * string_count > len(data):
        return []
    out: list[str] = []
    for i in range(string_count):
        (item_off,) = struct.unpack_from("<I", data, strings_off + i * 4)
        if item_off >= len(data):
            continue
        try:
            _utf16_size, p = _read_uleb128(data, item_off)
        except IndexError:
            continue
        end = data.find(b"\x00", p)
        if end < 0:
            end = len(data)
        out.append(data[p:end].decode("utf-8", "replace"))
        if len(out) >= cap:
            break
    return out
