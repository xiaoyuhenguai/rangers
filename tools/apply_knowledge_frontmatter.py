"""给 references/knowledge 与 references/methodology 语料补 frontmatter (§6.2)。

frontmatter = 四类机器可用索引 (tech_stack / cwe_ids / chains_with / severity_boost)
+ 触发/退出契约 (whenToUse / preconditions / procedure / stopConditions)。

设计要点:
- 幂等: 已有 frontmatter 的文件默认跳过 (--force 才重写), 避免覆盖人工精修。
- 单一事实来源在**文件本身**: 本脚本只是把元数据一次性写入语料的批处理工具,
  运行时读取走 rangers/core/knowledge.py 的 split_frontmatter/doc_meta。
- 只写 frontmatter, 正文一字不动。

用法:
    python tools/apply_knowledge_frontmatter.py [--check] [--force]
    --check 只报告缺 frontmatter 的文件, 不写盘 (供 CI 用)。
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
KNOWLEDGE = ROOT / "references" / "knowledge"
METHODOLOGY = ROOT / "references" / "methodology"

REQUIRED = ("tech_stack", "cwe_ids", "chains_with", "severity_boost",
            "whenToUse", "preconditions", "procedure", "stopConditions")


def _k(tech, cwe, chains, boost, when, pre, proc, stop) -> dict:
    return {
        "tech_stack": tech,
        "cwe_ids": cwe,
        "chains_with": chains,
        "severity_boost": boost,
        "whenToUse": when,
        "preconditions": pre,
        "procedure": proc,
        "stopConditions": stop,
    }


META: dict[str, dict] = {
    # ---- knowledge/ : 漏洞类 POC 语料 ----------------------------------------
    "knowledge/01-sql-injection.md": _k(
        ["web", "php", "mysql", "mssql", "postgresql", "oracle", "java", "asp"],
        ["CWE-89"], ["lfi", "cmdi", "deserialization"],
        {"lfi": "注入点具备 FILE 权限时可直接读写文件升级为 LFI→RCE",
         "cmdi": "数据库 xp_cmdshell/UDF 可升级为命令执行"},
        "参数被拼进 SQL 语句, 或响应出现数据库报错/布尔/时序差异特征",
        ["已取得含该参数的基线流量", "至少一个可变异位置 (引号/括号/注释)"],
        ["引号探测看报错回显", "布尔成对对照", "时间盲注统计采样", "联合查询/堆叠确认回显"],
        ["参数被证实完全参数化且无拼接痕迹", "连续 3 次采样方差已排除时序噪声"],
    ),
    "knowledge/02-xss.md": _k(
        ["web", "javascript", "html", "dom"], ["CWE-79"], ["csrf", "info-disclosure"],
        {"csrf": "XSS 可读取 CSRF token, 使同源防护失效",
         "info-disclosure": "XSS 可读取页面内敏感数据"},
        "用户输入被反射/存储进 HTML 或 JS 上下文且编码不充分",
        ["存在可控反射点或存储点", "能观测响应中的注入位置"],
        ["判定输出上下文", "最小 payload 反射验证", "浏览器执行凭据", "存储型/盲打升级"],
        ["所有上下文均被严格编码", "CSP 与编码双重阻断且无可用绕过"],
    ),
    "knowledge/03-ssti.md": _k(
        ["web", "python", "jinja2", "php", "twig", "java", "freemarker"],
        ["CWE-1336", "CWE-94"], ["cmdi", "lfi"],
        {"cmdi": "模板沙箱逃逸直接执行系统命令"},
        "用户输入进入模板渲染且回显含渲染结果或报错",
        ["确认输入被模板引擎解释", "有可观测的渲染回显"],
        ["算术探测 {{7*7}}", "引擎指纹判定", "沙箱逃逸 payload", "命令执行确认"],
        ["输入被转义为字面量", "模板引擎禁用表达式求值"],
    ),
    "knowledge/04-command-injection.md": _k(
        ["web", "php", "python", "java", "nodejs", "shell"], ["CWE-78"],
        ["ssrf", "deserialization"],
        {"ssrf": "命令执行可探测内网并横向移动"},
        "参数被拼进系统命令/管道, 或存在命令拼接特征",
        ["存在疑似命令拼接参数", "有可观测回显或带外通道"],
        ["分隔符探测 ; | &&", "时间延迟确认", "带外 DNS/HTTP 回显", "盲注统计确认"],
        ["参数被严格白名单且无拼接", "多次采样已排除时序噪声"],
    ),
    "knowledge/05-ssrf.md": _k(
        ["web", "php", "python", "java", "nodejs", "cloud"], ["CWE-918"],
        ["info-disclosure", "cmdi"],
        {"info-disclosure": "SSRF 读取云元数据获取临时凭据",
         "cmdi": "结合 gopher/dict 打内网服务"},
        "参数控制服务端发起请求的目标地址",
        ["存在 URL/主机可控参数", "有带外回显通道或时间差"],
        ["内网/回环地址探测", "云元数据端点", "协议走私 gopher/dict", "带外确认"],
        ["目标被严格白名单限制", "多次采样确认无出网能力"],
    ),
    "knowledge/06-xxe.md": _k(
        ["web", "xml", "java", "php"], ["CWE-611"], ["ssrf", "lfi"],
        {"ssrf": "XXE 可发起内网请求", "lfi": "XXE 可读取本地文件"},
        "存在 XML 解析入口且外部实体未被禁用",
        ["存在接受 XML 的接口", "响应或带外可观测"],
        ["内联实体探测", "外部实体读文件", "带外 DTD 盲打", "参数实体 OOB"],
        ["解析器禁用外部实体", "输入非 XML 或被严格过滤"],
    ),
    "knowledge/07-path-traversal.md": _k(
        ["web", "php", "java", "python", "nodejs"], ["CWE-22", "CWE-98"],
        ["lfi", "info-disclosure"],
        {"lfi": "目录穿越读取源码后可审计出更深漏洞",
         "info-disclosure": "穿越读取配置/凭据"},
        "文件名/路径参数可控且用于文件读取或包含",
        ["存在路径/文件名参数", "有回显或错误信息"],
        ["基础 ../ 探测", "编码/双写绕过", "绝对路径与伪协议", "读取已知文件确认"],
        ["参数被 basename/白名单限制", "读取路径被完全规范化",
         {"techniques": ["php-filter", "data-wrapper"], "accept": ["inapplicable"],
          "reason": "目标非 PHP 运行时 (无 php://filter / data:// wrapper 支持) —— "
                    "该技术在本目标上无法给出判定, 记带证据的 inapplicable 即可豁免, "
                    "不因此把 lfi 项判成永久缺口"}],
    ),
    "knowledge/08-file-upload.md": _k(
        ["web", "php", "java", "asp"], ["CWE-434"], ["cmdi", "deserialization"],
        {"cmdi": "上传可执行文件直接获得命令执行",
         "deserialization": "上传恶意序列化对象触发反序列化"},
        "存在文件上传入口且校验不严",
        ["存在上传接口", "上传后可访问或触发"],
        ["类型/MIME 绕过", "后缀与内容校验绕过", "解析配置绕过", "上传后访问确认"],
        ["上传文件不可访问且无解析路径", "服务端重编码并移除可执行内容"],
    ),
    "knowledge/09-auth.md": _k(
        ["web", "jwt", "oauth", "saml"], ["CWE-287", "CWE-306"], ["idor", "csrf"],
        {"idor": "认证绕过后可遍历对象", "csrf": "认证态可被跨站触发"},
        "存在登录/会话/令牌机制且可能有弱校验",
        ["已取得认证相关流量", "有可对照的合法/非法身份"],
        ["弱口令与默认凭据", "JWT 算法/密钥混淆", "会话固定与失效", "认证绕过对照"],
        ["令牌签名与绑定严格校验", "多次尝试后确认无弱口令"],
    ),
    "knowledge/10-deserialization.md": _k(
        ["web", "java", "php", "python"], ["CWE-502"], ["cmdi", "lfi"],
        {"cmdi": "反序列化 gadget 链直达命令执行"},
        "存在序列化数据入口 (cookie/参数/文件)",
        ["定位序列化格式与入口", "有可观测回显或带外"],
        ["格式指纹识别", "gadget 链构造", "带外 DNS 确认", "命令执行确认"],
        ["入口不接受外部序列化数据", "类白名单严格限制"],
    ),
    "knowledge/11-idor.md": _k(
        ["web", "api", "rest"], ["CWE-639"], ["info-disclosure", "auth"],
        {"info-disclosure": "越权遍历可批量泄露数据", "auth": "结合认证绕过扩大影响"},
        "资源标识由客户端控制且缺少归属校验",
        ["存在对象 ID 参数", "有两个不同归属的身份"],
        ["双身份对照", "ID 遍历/枚举", "越权读写确认", "策略流量对照"],
        ["服务端强制校验归属", "对象 ID 不可枚举且绑定会话"],
    ),
    "knowledge/12-csrf.md": _k(
        ["web", "html"], ["CWE-352"], ["xss", "business-logic"],
        {"xss": "XSS 可直接读取 token 绕过 CSRF 防护",
         "business-logic": "CSRF 触发状态变更扩大业务影响"},
        "状态变更请求缺少 token 或 SameSite 防护",
        ["存在状态变更接口", "无 token 或 token 可预测"],
        ["检查 token/SameSite", "构造跨站表单", "浏览器实测触发", "确认状态变更"],
        ["所有状态变更均有不可预测 token", "SameSite=Lax/Strict 且无绕过"],
    ),
    "knowledge/13-info-disclosure.md": _k(
        ["web", "cloud", "git", "debug"], ["CWE-200", "CWE-538"], ["auth", "lfi"],
        {"auth": "泄露凭据可直接登录", "lfi": "泄露路径/源码辅助读取"},
        "存在调试端点/版本文件/仓库元数据/备份文件泄露",
        ["可访问目标根路径", "有目录/文件枚举能力"],
        ["常见敏感路径探测", ".git/.env/备份文件", "调试端点与错误页", "确认内容有效性"],
        ["敏感路径均返回统一 404", "服务端禁用调试与目录列举"],
    ),
    "knowledge/14-mobile-android.md": _k(
        ["android", "mobile", "apk"], ["CWE-312", "CWE-522"], ["info-disclosure"],
        {"info-disclosure": "本地存储/日志泄露凭据"},
        "分析 Android 应用静态/动态存储与组件暴露",
        ["已获得 APK 或安装包", "有可分析的设备/沙箱"],
        ["清单与组件暴露审查", "本地存储与日志检查", "动态 Hook 观测", "后端 API 复用验证"],
        ["关键数据均加密且密钥受硬件保护", "无组件暴露且流量全程加密绑定"],
    ),
    "knowledge/15-prompt-injection.md": _k(
        ["llm", "ai", "web"], ["CWE-1426"], ["info-disclosure", "ssrf"],
        {"info-disclosure": "越权读取系统提示/工具数据",
         "ssrf": "诱导模型调用工具发起请求"},
        "目标应用将用户输入拼进 LLM 提示或工具调用",
        ["存在 LLM 交互入口", "可观测模型输出或工具副作用"],
        ["直接指令覆盖探测", "间接注入 (文档/网页)", "工具调用诱导", "数据外泄通道确认"],
        ["输入与指令严格隔离且工具白名单受限", "输出侧无敏感数据回显"],
    ),
    "knowledge/16-apk-unpacking.md": _k(
        ["android", "apk", "mobile"], [], ["mobile-android"],
        {"mobile-android": "脱壳后可静态审计业务逻辑与密钥"},
        "APK 存在加固壳需要脱壳后再分析",
        ["已获得 APK", "识别出加固厂商特征"],
        ["壳特征识别", "脱壳/内存 dump", "重建 dex 校验", "交付静态审计"],
        ["壳无法识别或脱壳后无法重建", "目标允许动态分析替代静态"],
    ),
    # ---- methodology/ : 方法论语料 ------------------------------------------
    "methodology/recon-fingerprints.md": _k(
        ["web", "dns", "http"], [], ["info-disclosure"],
        {}, "需要识别目标技术栈/组件/中间件指纹",
        ["已获得目标响应或资产列表"],
        ["响应头/body 指纹", "favicon/路径特征", "版本号提取"],
        ["指纹置信度不足且无更多观测"],
    ),
    "methodology/version-fingerprints.md": _k(
        ["web", "http"], [], ["info-disclosure"],
        {}, "需要把观测到的版本号映射到已知漏洞",
        ["已提取到组件与版本"],
        ["版本规范化", "匹配 CVE/公告", "确认可利用性"],
        ["版本区间不匹配或无公开利用"],
    ),
    "methodology/http-protocol.md": _k(
        ["web", "http"], [], ["ssrf", "cmdi"],
        {}, "需要操纵 HTTP 协议层 (方法/头/分块/走私)",
        ["已取得原始请求流量"],
        ["方法/头变异", "分块与内容长度冲突", "连接复用探测"],
        ["服务端严格规范化请求", "多次探测无协议差异"],
    ),
    "methodology/waf-bypass.md": _k(
        ["web", "waf"], [], ["sqli", "xss", "cmdi"],
        {}, "注入/攻击 payload 被 WAF 拦截需要绕过",
        ["已确认存在 WAF 拦截", "有可用对照响应"],
        ["编码/大小写/注释绕过", "分块与参数污染", "协议层绕过"],
        ["绕过尝试均被拦截", "确认无可用编码变形"],
    ),
    "methodology/injection-server.md": _k(
        ["web", "php", "java", "python"], [], ["sqli", "cmdi", "ssti"],
        {}, "服务端注入类攻击的系统化排查",
        ["已定位可控输入点"],
        ["输入点归类", "按类选择注入技术", "证据留存"],
        ["所有输入点均确认不可注入"],
    ),
    "methodology/ssrf-lateral-cloud.md": _k(
        ["web", "cloud", "aws", "aliyun"], [], ["ssrf", "info-disclosure"],
        {}, "SSRF 命中后向云元数据/内网横向",
        ["已确认可发起服务端请求"],
        ["元数据端点探测", "临时凭据获取", "内网服务枚举"],
        ["出网被限制且元数据不可达"],
    ),
    "methodology/chain-correlation.md": _k(
        ["web"], [], ["sqli", "ssrf", "cmdi"],
        {}, "把已证实的多个发现连成攻击链",
        ["存在 ≥2 个已确认发现"],
        ["识别前置/后置关系", "给出验证步骤", "落库 attack-path"],
        ["发现之间无可达依赖"],
    ),
    "methodology/xss-waf-bypass.md": _k(
        ["web", "waf", "javascript"], [], ["xss"],
        {}, "XSS payload 被 WAF/过滤器拦截",
        ["已确认反射点", "payload 被拦截"],
        ["上下文化编码绕过", "事件/标签变形", "编码与注释拆分"],
        ["所有上下文变形均被拦截"],
    ),
    "methodology/ssti-waf-bypass.md": _k(
        ["web", "waf", "python", "php"], [], ["ssti"],
        {}, "SSTI payload 被 WAF 拦截",
        ["已确认模板注入点", "payload 被拦截"],
        ["关键字拼接绕过", "编码/属性访问绕过", "沙箱逃逸变体"],
        ["所有变形均被拦截"],
    ),
    "methodology/cmdi-waf-bypass.md": _k(
        ["web", "waf", "shell"], [], ["cmdi"],
        {}, "命令注入 payload 被 WAF 拦截",
        ["已确认命令拼接点", "payload 被拦截"],
        ["分隔符变形", "变量拼接与编码", "盲注/带外替代"],
        ["所有变形均被拦截且无带外通道"],
    ),
    "methodology/xxe-waf-bypass.md": _k(
        ["web", "waf", "xml"], [], ["xxe"],
        {}, "XXE payload 被 WAF 拦截",
        ["已确认 XML 解析入口", "payload 被拦截"],
        ["DTD 编码/外部引用变形", "参数实体拆分", "盲打带外替代"],
        ["所有变形均被拦截"],
    ),
    "methodology/lfi-waf-bypass.md": _k(
        ["web", "waf"], [], ["lfi"],
        {}, "路径穿越 payload 被 WAF 拦截",
        ["已确认文件读取点", "payload 被拦截"],
        ["编码/双写绕过", "绝对路径与伪协议", "日志包含升级"],
        ["所有变形均被拦截"],
    ),
    "methodology/upload-waf-bypass.md": _k(
        ["web", "waf"], [], ["upload"],
        {}, "文件上传校验被拦截需要绕过",
        ["已确认上传接口", "上传被拦截"],
        ["MIME/后缀变形", "内容魔数伪造", "解析配置与竞争上传"],
        ["所有绕过均被服务端重编码阻断"],
    ),
    "methodology/csrf-waf-bypass.md": _k(
        ["web", "waf"], [], ["csrf"],
        {}, "CSRF 防护/token 校验需要绕过",
        ["已确认状态变更接口", "存在 token 或 SameSite"],
        ["token 可预测性检查", "SameSite 绕过", "XSS 辅助读 token"],
        ["token 不可预测且 SameSite 严格"],
    ),
    "methodology/php-code-audit.md": _k(
        ["php", "web"], [], ["sqli", "lfi", "cmdi"],
        {}, "已获得 PHP 源码需要审计出可利用漏洞",
        ["已获得源码或可读文件"],
        ["危险函数定位", "数据流追踪", "可控性确认"],
        ["数据流均被过滤/参数化"],
    ),
    "methodology/java-code-audit.md": _k(
        ["java", "web"], [], ["deserialization", "cmdi"],
        {}, "已获得 Java 源码/字节码需要审计",
        ["已获得源码或反编译产物"],
        ["危险调用定位", "gadget 链梳理", "可控入口确认"],
        ["无可控入口或无可用 gadget"],
    ),
    "methodology/php-deserialization.md": _k(
        ["php", "web"], [], ["deserialization"],
        {}, "PHP 反序列化入口与 POP 链构造",
        ["定位 unserialize 入口"],
        ["魔术方法梳理", "POP 链构造", "带外确认"],
        ["无可控反序列化入口"],
    ),
    "methodology/container-escape.md": _k(
        ["linux", "docker", "k8s"], [], ["cmdi"],
        {}, "获得容器内执行后尝试逃逸/提权",
        ["已获得容器内命令执行"],
        ["能力/挂载检查", "内核与运行时漏洞", "宿主机可达性确认"],
        ["无特权且无可用逃逸面"],
    ),
    "methodology/api-authz.md": _k(
        ["web", "api", "rest"], [], ["idor", "auth"],
        {}, "API 授权模型与越权测试",
        ["已取得 API 流量", "有两个不同身份"],
        ["端点与角色矩阵", "水平/垂直越权对照", "策略流量留存"],
        ["服务端强制对象级授权"],
    ),
    "methodology/dual-session-differential.md": _k(
        ["web", "api"], [], ["idor", "auth"],
        {}, "用两个身份对照同一请求判定越权",
        ["有两个可登录身份"],
        ["同请求双身份重放", "响应差异判定", "控制变量"],
        ["两身份响应一致且均授权"],
    ),
    "methodology/default-credentials.md": _k(
        ["web", "ssh", "ftp"], [], ["auth"],
        {}, "存在登录入口需要尝试默认/弱凭据",
        ["存在认证入口"],
        ["厂商默认凭据表", "常见弱口令", "锁定策略观察"],
        ["无默认凭据且锁定策略生效"],
    ),
    "methodology/client-file-business.md": _k(
        ["web", "javascript", "api"], [], ["idor", "business-logic", "info-disclosure"],
        {}, "客户端与文件/业务逻辑交叉面排查",
        ["已收集前端与业务接口"],
        ["前端逻辑泄露分析", "文件与业务接口对照", "状态机梳理"],
        ["前端无敏感逻辑且接口授权严格"],
    ),
    "methodology/business-logic-scenarios.md": _k(
        ["web", "api"], [], ["business-logic", "idor"],
        {}, "业务逻辑缺陷的场景化排查",
        ["已梳理核心业务流程"],
        ["流程状态机建模", "越权/跳步/重放", "数值与并发竞争"],
        ["流程强约束且无绕步空间"],
    ),
    "methodology/verification-multi-evidence.md": _k(
        ["web"], [], ["sqli", "xss", "idor"],
        {}, "把候选发现用多份独立证据复现为终态",
        ["存在 candidate 发现"],
        ["独立重放", "结构化证据 (成对流量/控制值)", "证伪对照"],
        ["无法独立重放则保持 candidate"],
    ),
    "methodology/hypothesis-disproof-discipline.md": _k(
        ["web"], [], ["sqli", "ssrf", "idor"],
        {}, "把每个假设当成可证伪命题推进",
        ["存在待验证假设"],
        ["先写证伪条件", "动手验证", "出现反证即记 rejected"],
        ["反证成立即关闭该假设"],
    ),
    "methodology/knowledge-records.md": _k(
        ["web"], [], [],
        {}, "编写/维护结构化知识规则 (knowledge-records)",
        ["需要把攻击面信号固化为机读规则"],
        ["定义 signals", "定义 validation", "登记 owner 角色"],
        ["信号无法机读化则退回人工方法论"],
    ),
    "methodology/freeattack-templates.md": _k(
        ["web"], [], ["ssrf", "cmdi"],
        {}, "自由攻击阶段的模板化探索",
        ["主流程已闭合, 需补盲区"],
        ["模板选择", "受控执行", "记录并证伪"],
        ["模板均不适用或无新面"],
    ),
    "methodology/mobile-dynamic-validation.md": _k(
        ["android", "mobile"], [], ["info-disclosure"],
        {}, "移动端动态验证 (Hook/抓包/存储)",
        ["已获得可运行环境"],
        ["动态 Hook 观测", "流量抓取", "存储与日志检查"],
        ["关键数据加密且无动态观测点"],
    ),
}


def render_frontmatter(meta: dict) -> str:
    body = yaml.safe_dump(meta, allow_unicode=True, sort_keys=False, default_flow_style=False)
    return f"---\n{body}---\n\n"


def apply(*, check: bool = False, force: bool = False) -> int:
    problems = 0
    written = 0
    for rel, meta in META.items():
        path = ROOT / "references" / rel
        if not path.is_file():
            print(f"[missing] {rel}", file=sys.stderr)
            problems += 1
            continue
        text = path.read_text(encoding="utf-8")
        has_fm = text.startswith("---\n") or text.startswith("---\r\n")
        if has_fm and not force:
            continue
        if check:
            print(f"[no-frontmatter] {rel}", file=sys.stderr)
            problems += 1
            continue
        if has_fm and force:
            from rangers.core.knowledge import split_frontmatter
            _, text = split_frontmatter(text)
        path.write_text(render_frontmatter(meta) + text.lstrip("\n"), encoding="utf-8")
        written += 1
    if not check:
        print(f"frontmatter written: {written} file(s)")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="只报告, 不写盘")
    parser.add_argument("--force", action="store_true", help="覆盖已有 frontmatter")
    args = parser.parse_args()
    return 1 if apply(check=args.check, force=args.force) else 0


if __name__ == "__main__":
    raise SystemExit(main())