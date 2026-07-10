#!/usr/bin/env python3
"""增强版：使用仓颉官方文档回填知识图谱 MD 文档。

从 knowledge/graph/C*.kv 读取内容，结合官方文档知识生成更充实的 MD，
特别针对 KV 中 root_cause/solution 为占位符的条目生成有意义的参考内容。

用法:
    python3 scripts/sync_kv_to_md.py --with-official   # 使用官方文档增强
    python3 scripts/sync_kv_to_md.py --with-official --dry-run
"""

import argparse
import glob
import os
import sys
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GRAPH_DIR = os.path.join(ROOT, "knowledge", "graph")
DOC_DIR = os.path.join(ROOT, "knowledge", "doc")

CATEGORY_LABELS = {
    "compile": "编译错误", "link": "链接错误", "platform": "平台错误",
    "dependency": "依赖错误", "toolchain": "工具链错误", "runtime": "运行时错误",
}

PLACEHOLDER_PATTERNS = [
    "（待补充", "待补充",
    "请提供该错误的典型报错信息", "请描述导致该错误的常见原因",
    "请提供已验证的解决步骤和验证命令",
    "请贡献者根据实际编译经验填写", "请贡献者提供已验证的解决方案",
]

# ============================================================
# 官方文档参考内容（摘自 https://gitcode.com/Cangjie/cangjie_docs）
# ============================================================

OFFICIAL_REFERENCE = {
    "link": {
        "general": """
仓颉通过 `foreign` 关键字声明外部 C 函数，通过 `@C` 修饰 struct 和函数实现 C 互操作。
C 互操作涉及类型映射（CType）、调用约定（@CallingConv）、unsafe 上下文等机制。
链接错误通常发生在以下环节：
1. **foreign 声明与 C 符号不匹配**：函数名、参数类型或返回值类型映射错误
2. **库文件缺失**：cjpm.toml 中 [ffi.c] 路径配置不正确
3. **链接器参数错误**：缺少 -l（库名）或 -L（库路径）选项
4. **交叉编译 sysroot 缺失**：目标平台的运行时库未安装""",
        "solutions": """
1. 检查 foreign 声明的函数名与 C 头文件中的符号名完全一致（区分大小写）
2. 确认 C 动态库/静态库已安装：
   ```bash
   # Linux: 检查 .so 是否存在
   ldconfig -p | grep <library>
   # macOS: 检查 .dylib
   find /usr/local/lib -name "*<library>*"
   ```
3. 在 cjpm.toml 中正确配置 C 库路径：
   ```toml
   [ffi.c]
   mylib = { path = "./libs/" }
   ```
4. 使用 `cjc -l <lib> -L <path>` 指定链接参数
5. 若为交叉编译，确认 `--sysroot` 指向正确的 SDK 路径""",
    },
    "platform": {
        "general": """
仓颉支持多平台编译：macOS、Linux、Windows、HarmonyOS、Android、iOS。
平台相关问题通常源于：
1. **交叉编译工具链缺失**：目标平台的 SDK 未安装或路径未配置
2. **系统库不兼容**：glibc vs musl、dylib 隔离、Windows 路径限制
3. **架构不匹配**：目标三元组名称错误，如 aarch64 vs x86_64
4. **平台特有约束**：HarmonyOS ELF 签名、/tmp 只读、SELinux 策略""",
        "solutions": """
1. 确认已安装对应平台的仓颉 SDK：
   ```
   # 查看当前支持的编译目标
   cjc --version
   # 交叉编译示例
   cjc main.cj --target=aarch64-linux-ohos --sysroot=<path>
   ```
2. 使用 `platform.detect_platform()` 或 `cjc-run.py platform detect` 自动检测
3. 检查目标三元组名称是否正确，支持的名称包括：
   - `x86_64-linux-gnu` / `aarch64-linux-gnu`（Linux）
   - `aarch64-apple-darwin` / `x86_64-apple-darwin`（macOS）
   - `x86_64-windows-gnu`（Windows）
   - `aarch64-linux-ohos`（HarmonyOS）
   - `aarch64-linux-android<level>`（Android）
4. 动态库部署时确认 `LD_LIBRARY_PATH` 包含库路径""",
    },
    "dependency": {
        "general": """
cjpm（仓颉项目管理工具）是仓颉官方依赖管理工具。依赖配置在 cjpm.toml 的 `[dependencies]` 段。
支持的依赖来源包括 git 仓库、本地路径、以及中央仓库。
依赖错误通常源于：
1. **版本冲突**：多个包依赖同一库的不同版本
2. **Git 依赖不可达**：仓库地址/分支/tag 错误或网络问题
3. **路径依赖不存在**：`path = "./xxx"` 指向的目录不存在或缺少 cjpm.toml
4. **stdx 版本不兼容**：stdx 版本与仓颉编译器版本不匹配""",
        "solutions": """
1. 运行 `cjpm tree` 查看完整依赖树，定位冲突来源
2. 运行 `cjpm update` 更新 cjpm.lock 到兼容版本
3. 在 cjpm.toml 中显式指定版本约束：
   ```toml
   [dependencies]
   mylib = { git = "https://...", tag = "v1.0.0" }
   # 或本地路径
   mylib = { path = "../mylib" }
   ```
4. 清理并重新解析：
   ```bash
   rm cjpm.lock && cjpm update
   ```
5. 检查 stdx 版本与 cjc 版本匹配：
   ```bash
   cjc --version      # 查看编译器版本
   cat cjpm.toml      # 检查 cjc-version 字段
   ```""",
    },
    "runtime": {
        "general": """
仓颉运行时异常包括 Error（系统内部错误或资源耗尽）和 Exception（逻辑/IO 错误）。
常见运行时异常类：
- `ConcurrentModificationException`：并发修改
- `NoneValueException`：Option 值为 None 时访问
- `OverflowException`：算术运算溢出
- `NegativeArraySizeException`：数组大小为负
- `IllegalArgumentException`：不合法参数
- `ArrayIndexOutOfBoundsException`：数组下标越界""",
        "solutions": """
1. Option 类型使用 `match` 或 `getOrThrow()` 或 `??` coalescing 操作符安全解包
2. 整数运算注意溢出策略：`--int-overflow=[throwing|wrapping|saturating]`
3. 数组访问前检查下标范围：`if (i >= 0 && i < arr.size) { ... }`
4. 资源使用后用 `try-finally` 或 `using` 确保释放
5. 并发集合使用同步机制或不可变数据结构
6. 使用 `try-catch` 捕获预期异常：```cangjie
   try {
       // 可能抛出异常的代码
   } catch (e: NoneValueException) {
       // 处理 None 情况
   } catch (e: OverflowException) {
       // 处理溢出
   }
   ```""",
    },
    "toolchain": {
        "general": """
仓颉工具链包括 `cjc`（编译器）、`cjpm`（项目管理）、`cjfmt`（格式化）、`cjlint`（静态检查）、
`cjdb`（调试器）、`cjcov`（覆盖率）等工具。
工具链问题包括：
1. cjpm.toml 配置文件语法错误（TOML 格式错误、键名冲突）
2. 编译器内部错误 ICE（编译器崩溃或 panic）
3. 编译器版本与项目要求不匹配
4. 增量缓存损坏导致编译异常""",
        "solutions": """
1. 使用 `cjpm check` 验证 cjpm.toml 配置是否正确
2. 确认编译器版本兼容：`cjc --version`，检查 cjpm.toml 中 cjc-version 字段
3. 清理增量缓存后重试：
   ```bash
   cjpm clean && cjpm build
   ```
4. 使用 `cjpm build -V` 查看详细编译命令日志
5. 若遇到编译器 ICE（内部错误），简化复现最小用例后向社区报告
6. cjfmt/cjlint 配置问题检查 `.cjfmt.yaml` 或项目根目录下的配置文件""",
    },
    "compile": {
        "general": """
仓颉编译器前端（cjc-frontend）将源码编译为 LLVM IR，后端链接生成可执行文件或库。
编译错误涵盖词法、语法、语义三个阶段。
常见编译错误来源：
1. 语法错误：关键字冲突（如 init/type/True/False 为关键字）、括号不匹配
2. 类型错误：泛型约束不满足、类型推断失败、型变规则违反
3. 语义错误：模式不穷举、重复定义、可见性违规、不可达代码
4. 宏展开错误：宏属性不适用、quote 语法错误、递归超限
5. 语言特性限制：late 仅 struct 可用、lambda 捕获约束、Option 安全解包要求""",
        "solutions": """
1. 仔细阅读编译器错误输出，定位具体文件和行号
2. 使用 `cjc-run.py engine "<error>"` 匹配知识图谱查找方案
3. 注意仓颉关键字列表（init/type/True/False/Null/Unit/late 等），避免用作标识符
4. enum case 名避开关键字，建议加前缀如 TInvalid/TTrue
5. 泛型约束使用逗号分隔不同类型形参，使用 `&` 连接同一类型的多个约束
6. match 表达式必须穷举所有分支，空分支使用 `=> ()`
7. unsafe 表达式必须放在 unsafe 块中
8. 条件编译使用 `@When` 属性：`@When(target: "aarch64-linux-ohos")`""",
    },
}

# 特定条目的官方文档补充
ENTRY_SPECIFIC = {
    "C030": {  # Option 不安全解包
        "detail": """
Option 类型是仓颉中表示可空值的核心类型，有 `Some(v)` 和 `None` 两个构造器。
直接对 Option 值进行 .value 或 .get() 操作会导致编译错误，因为 Option 没有这些方法。
安全的解包方式包括：
1. **模式匹配**（最安全）：```cangjie
   match (opt) {
       case Some(v) => use(v)
       case None => fallback
   }
   ```
2. **coalescing 操作符 `??`**：`let v = opt ?? defaultValue`
3. **问号操作符 `?.`**：`let r = opt?.field`（链式安全访问）
4. **getOrThrow()**：`let v = opt.getOrThrow()`（值为 None 时抛出 NoneValueException）""",
    },
    "C500": {  # 空引用异常
        "detail": """
空引用异常（NoneValueException）是仓颉中最常见的运行时异常之一，当 Option 值为 None
却尝试获取其值时抛出。这通常发生在：
1. 未检查 Option 值就直接调用 `.getOrThrow()`
2. Map 中查找不存在的 key
3. 错误地假设函数返回值一定非空

解决方案：始终使用 match 或 ?? 安全解包 Option 类型""",
    },
    "C508": {  # 死锁
        "detail": """
仓颉通过 `spawn` 关键字创建轻量级线程。死锁通常发生在多个线程以不同顺序获取锁时。
避免死锁的原则：
1. 始终按固定顺序获取多个锁
2. 使用超时机制：`tryLock(timeout)` 而非 `lock()`
3. 优先使用不可变数据结构和通道通信而非共享内存
4. 避免在持有锁时调用可能阻塞的外部函数""",
    },
    "C525": {  # 数据竞争
        "detail": """
数据竞争发生在多个线程同时读写同一可变变量且至少一个线程是写操作时。
仓颉中 `spawn` 捕获的变量必须满足 `Send` 约束。
避免数据竞争的方法：
1. 使用不可变数据：`let` 声明的变量不可变，可安全共享
2. 使用同步原语：`Mutex`、`RwLock` 保护共享数据
3. 使用通道（Channel）在线程间传递消息而非共享状态
4. 使用原子类型：`AtomicInt64`、`AtomicBool` 等""",
    },
    "C531": {  # Unicode 转义
        "detail": """
仓颉字符串中 Unicode 转义必须使用大括号语法 `\\u{XX}`，不接受 C/Python 的 `\\u00XX` 写法。
```cangjie
// ❌ 错误：Python 风格
let s = "\\u001B[31m"  // 期望的红颜色 ANSI 码

// ✅ 正确：仓颉风格
let s = "\\u{1B}[31m"
let r = r'\\u{1B}'  // Rune 字面量同样使用大括号
```""",
    },
    "C532": {  # 命名参数默认值
        "detail": """
仓颉中只有命名参数（named parameter）可以设置默认值，位置参数不可以。
命名参数声明时参数名后加 `!` 后缀：
```cangjie
// ✅ 正确：命名参数 + 默认值
func foo(a!: Int64 = 10, b!: String = "hello"): Unit

// ❌ 错误：位置参数不能有默认值
func foo(a: Int64 = 10): Unit  // compile error

// 调用时命名参数用 name: value 不带 !
foo(a: 20, b: "world")
```""",
    },
    "C542": {  # init 关键字冲突
        "detail": """
仓颉中 `init` 是构造器关键字，不能用作普通函数名。
从 Python/Java 移植代码时，`__init__`/`init()` 函数需要改名：
```cangjie
// ❌ 错误：func init() 是关键字
func init(): Unit { ... }

// ✅ 正确：改名避开关键字
func initialize(): Unit { ... }
func initConsole(): Unit { ... }
```""",
    },
    "C407": {  # ICE
        "detail": """
编译器内部错误（ICE - Internal Compiler Error）是编译器自身的 bug 导致的崩溃或 panic。
ICE 通常表现为 `SIGSEGV`、`assertion failed` 或 `panic: ...`。
遇到 ICE 时的处理步骤：
1. 简化复现用例：删除不相关代码，保留最小可复现片段
2. 清理增量缓存后重试：`cjpm clean && cjpm build`
3. 确认使用的仓颉编译器版本是否为最新
4. 向仓颉社区提交 bug report，附上最小复现用例和编译器版本信息""",
    },
    "C025": {  # 泛型类型推断失败
        "detail": """
泛型类型参数推断失败时，需要显式标注类型参数：
```cangjie
// ❌ 类型推断失败
let map = HashMap()
map.put("key", 1)

// ✅ 显式标注类型参数
let map = HashMap<String, Int64>()
map.put("key", 1)
```
注意仓颉中泛型约束使用 `where` 子句，多个约束用 `&` 连接：
```cangjie
func foo<T>(x: T): Unit where T <: Comparable<T> & ToString
```""",
    },
}

# 编译错误(C025-C054)的通用补充
COMPILE_ENHANCEMENTS = {
    "C026": "型变规则违反：仓颉支持声明处型变标注（协变 `out`、逆变 `in`）。型变违反通常发生在将协变类型用于入参位置或将逆变类型用于返回值位置。检查泛型参数的型变标注是否正确。",
    "C027": "where 约束条件不满足：泛型函数/类型的 where 子句要求类型实现某些接口，但实际类型参数未实现。检查泛型约束是否完整，确认类型确实实现了所需接口。",
    "C028": "类型别名循环引用：类型别名的定义不能间接引用自身。例如 `type A = B; type B = A` 会导致无限展开。检查类型别名定义链是否存在环。",
    "C029": "不可变结构体调用 mut 函数：结构体实例用 `let` 声明时不可变，不能调用 `mut` 修饰的函数。改用 `var` 声明结构体实例，或移除函数上的 `mut` 修饰。",
    "C031": "Lambda 捕获变量生命周期错误：lambda 表达式捕获的引用变量在 lambda 执行时可能已失效。避免捕获局部变量的引用，或使用 `move` 语义将变量所有权移入 lambda。",
    "C032": "管道运算符 `|>` 类型不匹配：管道左侧表达式的类型必须与右侧函数参数类型匹配。检查管道链中每步的类型是否一致，必要时使用临时变量分解管道链。",
    "C033": "函数重载解析歧义：有多个重载版本匹配当前调用，编译器无法确定选哪个。增加参数类型显式转换，或移除歧义重载版本。",
    "C034": "运算符重载冲突：同一个运算符被多次重载，或重载签名与语言预定义运算符冲突。检查 `operator func ==` 等重载定义是否重复。",
    "C035": "菱形继承冲突：类实现了多个接口，这些接口有相同签名的默认方法。在类中显式覆盖该方法以消除歧义。",
}


def is_placeholder(text):
    if not text:
        return True
    for pat in PLACEHOLDER_PATTERNS:
        if pat in text:
            return True
    return False


def has_real_content(md_path):
    if not os.path.exists(md_path):
        return False
    with open(md_path, "r", encoding="utf-8") as f:
        content = f.read()
    for pat in PLACEHOLDER_PATTERNS:
        if pat in content:
            return False
    return True


def format_match_keywords(keywords_str):
    if not keywords_str:
        return "（待补充）"
    parts = [k.strip() for k in keywords_str.split(",") if k.strip()]
    seen = set()
    unique = []
    for p in parts:
        if p.lower() not in seen:
            seen.add(p.lower())
            unique.append(p)
    return "、".join(unique)


def generate_trigger_messages(keywords_str):
    parts = [k.strip() for k in keywords_str.split(",") if k.strip()]
    messages = []
    for p in parts[:6]:
        p = p.strip()
        if p:
            messages.append(f'- 编译器提示包含 "{p}"')
    if not messages:
        messages.append("- 编译器报错信息包含相关关键词")
    return "\n".join(messages)


def get_official_ref(category, entry_id):
    """根据分类和条目 ID 返回官方文档参考内容"""
    ref = OFFICIAL_REFERENCE.get(category, {})
    result = {"root_cause": "", "solution": ""}

    # 检查是否有特定条目补充（ENTRY_SPECIFIC 已包含完整 root_cause + 方案描述）
    if entry_id in ENTRY_SPECIFIC:
        detail = ENTRY_SPECIFIC[entry_id].get("detail", "")
        result["root_cause"] = detail
        result["solution"] = f"""
请参照上方根因分析中列出的正确写法进行修正。核心原则：
1. 确认错误触发条件（关键词命中）是否与当前场景匹配
2. 根据根因分析中的示例代码，对比错误代码与正确代码的差异
3. 全项目搜索类似模式，统一修正
4. 修正后使用 `cjpm build --clean` 验证"""
        return result

    # 检查编译错误特定补充
    if category == "compile" and entry_id in COMPILE_ENHANCEMENTS:
        result["root_cause"] = COMPILE_ENHANCEMENTS[entry_id]
        result["solution"] = """
1. 仔细阅读编译器错误输出，定位到具体文件和行号
2. 使用 `cjc-run.py engine "<error>"` 查找知识图谱匹配更多方案
3. 如确认是语言特性不熟悉，建议查阅仓颉编程语言开发指南中对应语法主题
4. 修正后使用 `cjpm build --clean` 验证"""
        return result

    # 分类通用参考
    general = ref.get("general", "")
    solutions = ref.get("solutions", "")
    result["root_cause"] = general.strip()
    result["solution"] = solutions.strip()
    return result


def generate_md(data, use_official=False):
    """从 KV 数据生成完整的 MD 文档文本，可选使用官方文档增强"""
    entry_id = data.get("id", "C???")
    title = data.get("title", "")
    category = data.get("category", "")
    severity = data.get("severity", "error")
    match_keywords = data.get("match_keywords", "")
    root_cause = data.get("root_cause", "")
    solution = data.get("solution", "")
    verify = data.get("verify", "")
    principles = data.get("principles", [])

    lines = []
    # 标题
    lines.append(f"# {entry_id}: {title}")
    lines.append("")

    # 错误特征
    lines.append("## 错误特征")
    lines.append("")
    severity_label = "错误" if severity == "error" else "警告"
    cat_label = CATEGORY_LABELS.get(category, category)
    lines.append(f"- **类型**: {cat_label}（{severity_label}）")
    lines.append("")

    if match_keywords and not is_placeholder(match_keywords):
        lines.append("**匹配关键词**:")
        lines.append("")
        kw_formatted = format_match_keywords(match_keywords)
        lines.append(f"`{kw_formatted}`")
        lines.append("")
        lines.append("**常见触发消息**（包含以上关键词的典型编译器输出）：")
        lines.append("")
        lines.append(generate_trigger_messages(match_keywords))
        lines.append("")

    # 根因分析
    lines.append("## 根因分析")
    lines.append("")
    if root_cause and not is_placeholder(root_cause):
        lines.append(root_cause)
    elif use_official:
        ref = get_official_ref(category, entry_id)
        r = ref.get("root_cause", "")
        if r:
            lines.append(r)
        else:
            lines.append(f"（待补充 — 请根据实际编译经验补充 {entry_id} 的根因分析）")
    else:
        lines.append(f"（待补充 — 请根据实际编译经验补充 {entry_id} 的根因分析）")
    lines.append("")

    # 解决方案
    lines.append("## 解决方案")
    lines.append("")
    if solution and not is_placeholder(solution):
        lines.append(solution)
    elif use_official:
        ref = get_official_ref(category, entry_id)
        s = ref.get("solution", "")
        if s:
            lines.append(s)
        else:
            lines.append(f"（待补充 — 请提供已验证的解决方案和操作步骤）")
    else:
        lines.append(f"（待补充 — 请提供已验证的解决方案和操作步骤）")
    lines.append("")

    # 验证
    lines.append("## 验证")
    lines.append("")
    if verify and not is_placeholder(verify):
        lines.append("```bash")
        lines.append(verify)
        lines.append("```")
    else:
        lines.append("```bash")
        lines.append("cjpm build --clean")
        lines.append("```")
    lines.append("")

    # 相关条目
    lines.append("## 相关条目")
    lines.append("")
    if principles:
        lines.append("相关原则：" + "、".join(principles))

    # 嵌入实际参考内容的分类提示
    if use_official and category:
        lines.append("")
        lines.append("**该条目涉及以下仓颉语言特性，建议开发者熟悉对应语法：**")
        lines.append("")
        if category == "link":
            lines.append("""> `foreign` 关键字声明外部 C 函数
> `@C` 修饰 struct 和函数实现 C 互操作
> `unsafe` 块包裹 C 函数调用
> `CType` 接口约束 FFI 类型安全
> `CPointer<T>` / `CString` 类型与 C 指针/字符串映射
> 调用约定 `@CallingConv[CDECL]`""")
        elif category == "platform":
            lines.append("""> 目标三元组名称：`{arch}-{vendor}-{os}`
> 交叉编译选项：`--target` / `--sysroot` / `-L` / `-B`
> 平台检测：`cjc --version` 查看支持目标
> 动态库部署：`LD_LIBRARY_PATH` 环境变量""")
        elif category == "dependency":
            lines.append("""> `cjpm.toml` 配置：`[dependencies]` / `[ffi.c]` / `[replace]`
> 依赖来源：`git` / `path` / 中央仓库
> 依赖命令：`cjpm tree` / `cjpm update` / `cjpm check`
> lock 文件：`cjpm.lock` 锁定依赖版本""")
        elif category == "runtime":
            lines.append("""> 异常体系：`Error`（系统内部错误） / `Exception`（逻辑/IO 错误）
> Option 安全解包：`match` / `??` / `?.` / `getOrThrow()`
> 整数溢出策略：`--int-overflow=[throwing|wrapping|saturating]`
> 异常处理：`try-catch-finally` / `throw`""")
        elif category == "toolchain":
            lines.append("""> `cjc` 编译器：`--output-type` / `-p` / `-l` / `-L` / `--import-path`
> `cjpm` 项目管理：`build` / `check` / `update` / `tree` / `clean`
> `cjpm.toml`：`[package]` / `[workspace]` / `[dependencies]` / `[ffi.c]`
> 调试：`-g` 生成调试信息 / `cjdb` 调试器""")
        elif category == "compile":
            lines.append("""> `init`/`type`/`True`/`False`/`Null`/`Unit`/`late` 为关键字
> enum case 名避开关键字，建议加前缀
> 泛型约束使用 `where` 子句，多约束用 `&` 连接
> match 表达式必须穷举，空分支用 `=> ()`
> `unsafe` 块包裹不安全操作
> `@When` 属性实现条件编译""")

    lines.append("")
    lines.append("---")
    lines.append(
        f"*{entry_id} 内容部分参考仓颉官方开发者文档编写，"
        "欢迎通过 PR 补充实际编译案例和代码示例*"
    )
    lines.append("")

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="KV → MD 知识图谱同步工具（官方文档增强版）")
    parser.add_argument("--dry-run", action="store_true", help="预览改动但不写入")
    parser.add_argument("--force", action="store_true", help="强制覆写全部文件")
    parser.add_argument("--with-official", action="store_true",
                        help="使用仓颉官方文档内容增强根因分析和解决方案")
    args = parser.parse_args()

    kv_files = sorted(glob.glob(os.path.join(GRAPH_DIR, "C*.kv")))
    print(f"找到 {len(kv_files)} 个 KV 文件")
    if args.with_official:
        print("使用官方文档增强模式")

    stats = {"skipped": 0, "updated": 0, "dry_run": 0, "errors": 0}

    for kv_path in kv_files:
        base = os.path.basename(kv_path).replace(".kv", "")
        md_path = os.path.join(DOC_DIR, f"{base}.md")

        try:
            with open(kv_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except Exception as e:
            print(f"  [ERR] 无法解析 {kv_path}: {e}")
            stats["errors"] += 1
            continue

        if not data or "id" not in data:
            print(f"  [ERR] {kv_path}: 无效格式")
            stats["errors"] += 1
            continue

        # 强制模式或内容仍为空壳时才更新
        if not args.force and has_real_content(md_path):
            stats["skipped"] += 1
            continue

        # 生成 MD 内容
        md_content = generate_md(data, use_official=args.with_official)

        if args.dry_run:
            print(f"  [DRY] {base}.md ({len(md_content)} 字符)")
            stats["dry_run"] += 1
        else:
            with open(md_path, "w", encoding="utf-8") as f:
                f.write(md_content)
            print(f"  [WROTE] {base}.md ({len(md_content)} 字符)")
            stats["updated"] += 1

    print(f"\n统计: 跳过 {stats['skipped']} | 更新 {stats['updated']} | "
          f"预览 {stats['dry_run']} | 错误 {stats['errors']}")
    if stats["errors"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
