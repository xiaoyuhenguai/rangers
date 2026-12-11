"""Android 二进制 XML (AXML) 原生解析器。

格式 (小端 u16/u32):
    文件头: type=0x0003, headerSize=8, size
    子块流:
      0x0001 string pool  — headerSize=28, stringCount, flags(UTF8=1<<8),
                            stringsStart; 偏移表 u32[] 后是字符串数据
      0x0100 start ns / 0x0101 end ns
      0x0102 start element — ns, name, attrStart, attrSize, attrCount,
                            属性 {ns, name, rawValue, typedValue{size,res0,type,data}}
      0x0103 end element

值类型: 0x03 string (data=池引用), 0x10 int, 0x12 boolean (data 0/1),
其余 (reference/dimension/float) 回退 rawValue 或 str(data)。
"""
from __future__ import annotations

import struct

RES_STRING_POOL = 0x0001
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
UTF8_FLAG = 1 << 8


class AxmlError(ValueError):
    pass


def _parse_string_pool(data: bytes, off: int) -> list[str]:
    (_type, _hs, _size, string_count, _style_count, flags,
     strings_start, _styles_start) = struct.unpack_from("<HHIIIIII", data, off)
    strings: list[str] = []
    pos = off + 28  # headerSize 固定 28 (0x1C)
    for i in range(string_count):
        (str_off,) = struct.unpack_from("<I", data, pos + i * 4)
        p = off + strings_start + str_off
        if flags & UTF8_FLAG:
            u16_len = data[p]
            u8_len = data[p + 1] if u16_len & 0x80 else 0
            if u16_len & 0x80:  # 两字节长度 (大字符串)
                u16_len = ((u16_len & 0x7F) << 8) | data[p + 1]
                u8_len = data[p + 2]
                p += 3
            else:
                u8_len = data[p + 1]
                p += 2
            raw = data[p:p + u8_len]
            strings.append(raw.decode("utf-8", "replace"))
        else:
            (n,) = struct.unpack_from("<H", data, p)
            p += 2
            if n & 0x8000:  # 高位续长 (>32767 字符)
                (n2,) = struct.unpack_from("<H", data, p)
                p += 2
                n = ((n & 0x7FFF) << 16) | n2
            raw = data[p:p + n * 2]
            strings.append(raw.decode("utf-16-le", "replace"))
    return strings


def _resolve_value(strings: list[str], value_type: int, data: int,
                   raw_value: int) -> str:
    if value_type == 0x03:  # string
        if 0 <= data < len(strings):
            return strings[data]
        return ""
    if raw_value != 0xFFFFFFFF and raw_value < len(strings):
        return strings[raw_value]
    if value_type == 0x12:  # boolean
        return "true" if data else "false"
    if value_type in (0x10, 0x11):  # int dec/hex
        return str(data)
    return str(data)


def parse_axml(data: bytes) -> dict:
    """解析 AXML → {name, attrs, children} 树 (attrs 用本地名做 key)。"""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise AxmlError("不是有效的 AXML 文件 (magic 校验失败)")

    strings: list[str] = []
    pos = 8
    root: dict | None = None
    stack: list[dict] = []

    while pos + 8 <= len(data):
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size <= 0 or pos + chunk_size > len(data):
            break
        body = pos + header_size

        if chunk_type == RES_STRING_POOL:
            try:
                strings = _parse_string_pool(data, pos)
            except (struct.error, IndexError) as exc:
                raise AxmlError(f"字符串池解析失败: {exc}") from exc

        elif chunk_type == RES_XML_START_ELEMENT:
            # 节点头 16B (chunk头8 + line4 + comment4) 之后是 attrExt:
            # ns@+16, name@+20, attrStart@+24, attrSize@+26, attrCount@+28
            (_ns, name_ref) = struct.unpack_from("<II", data, pos + 16)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
            attrs: dict[str, str] = {}
            base = pos + 16 + attr_start
            for i in range(attr_count):
                a = base + i * attr_size
                a_ns, a_name, raw_value = struct.unpack_from("<III", data, a)
                v_size, _res0, v_type, v_data = struct.unpack_from("<HBBI", data, a + 12)
                key = strings[a_name] if a_name < len(strings) else str(a_name)
                attrs[key] = _resolve_value(strings, v_type, v_data, raw_value)
            name = strings[name_ref] if name_ref < len(strings) else "?"
            node: dict = {"name": name, "attrs": attrs, "children": []}
            if stack:
                stack[-1]["children"].append(node)
            elif root is None:
                root = node
            stack.append(node)

        elif chunk_type == RES_XML_END_ELEMENT:
            if stack:
                stack.pop()

        pos += chunk_size

    if root is None:
        raise AxmlError("AXML 中没有元素 (manifest 为空?)")
    return root


def find_elements(node: dict, name: str) -> list[dict]:
    """深度优先收集指定名字的元素。"""
    out: list[dict] = []
    if node.get("name") == name:
        out.append(node)
    for child in node.get("children") or []:
        out.extend(find_elements(child, name))
    return out
