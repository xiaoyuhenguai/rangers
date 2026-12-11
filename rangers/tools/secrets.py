"""通用硬编码密钥/凭证扫描模式 (miniapp / mobile 共用能力)。"""
from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("aliyun-accesskey", re.compile(r"\bLTAI[A-Za-z0-9]{12,24}\b"), "阿里云 AccessKeyId"),
    ("aws-accesskey", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS AccessKeyId"),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API Key"),
    ("firebase-url",
     re.compile(r"https://[a-z0-9-]+\.firebaseio\.com"), "Firebase 项目 URL"),
    ("named-key",
     re.compile(r"""(?i)\b(access[_-]?key[_-]?id|access[_-]?key[_-]?secret|secret[_-]?key|"""
                r"""app[_-]?secret|app[_-]?key|api[_-]?key|client[_-]?secret|"""
                r"""token|password)\b\s*["':=]\s*["']([A-Za-z0-9_\-+/=]{16,128})["']"""),
     "命名的密钥字段"),
    ("amap-key",
     re.compile(r"""(?i)\b(?:amap|gaode|高德)[_\-]?(?:map[_\-]?)?key\b\s*["':=]\s*["']?([0-9a-f]{32})"""),
     "高德地图 Key"),
    ("baidu-map-key",
     re.compile(r"""(?i)\bbaidu[_\-]?(?:map|ak)[_\-]?key\b\s*["':=]\s*["']?([A-Za-z0-9]{24,32})"""),
     "百度地图 Key"),
    ("tencent-map-key",
     re.compile(r"""(?i)\b(?:tencent|qq)[_\-]?(?:map|lbs)[_\-]?key\b\s*["':=]\s*["']?([A-Za-z0-9_-]{25,50})"""),
     "腾讯地图 Key"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b"), "JWT 令牌"),
    ("wx-appid", re.compile(r"\bwx[0-9a-f]{16}\b"), "微信 AppID"),
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "私钥块"),
    ("mongodb-uri",
     re.compile(r"mongodb(?:\+srv)?://[^/\s:\"']+:[^@\s:\"']+@"), "MongoDB 连接串 (含凭证)"),
    ("mysql-uri",
     re.compile(r"mysql://[^/\s:\"']+:[^@\s:\"']+@"), "MySQL 连接串 (含凭证)"),
    ("redis-uri",
     re.compile(r"redis(?:-cluster)?://[^@\s:\"']+:[^@\s:\"']+@"), "Redis 连接串 (含凭证)"),
    ("jdbc-url",
     re.compile(r"jdbc:[a-z0-9]+://[^\s\"']+:[^\s\"'/]+@"), "JDBC 连接串 (含凭证)"),
]


def mask_value(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "***"
    return value[:6] + "..." + value[-4:]


def scan_secrets(text_by_file: dict[str, str]) -> list[dict]:
    """扫 {文件: 文本} → [{kind, label, value(脱敏), file, context}] (不去重上限)。"""
    found: list[dict] = []
    seen: set[tuple] = set()
    for rel, text in text_by_file.items():
        for kind, pattern, label in SECRET_PATTERNS:
            for m in pattern.finditer(text):
                value = m.group(1) if m.groups() else m.group(0)
                key = (kind, value)
                if key in seen:
                    continue
                seen.add(key)
                start = max(0, m.start() - 40)
                context = text[start:m.end() + 20].replace("\n", " ").strip()
                found.append({
                    "kind": kind, "label": label, "value": mask_value(value),
                    "file": rel, "context": context[:140],
                })
    return found
