#!/usr/bin/env python3
"""
extract_compiler_diags.py — 从 cangjie_compiler Diag 源码中提取错误模式
======================================================================
扫描编译器诊断源文件，提取所有 DiagKind 标识符和错误消息字符串，
生成知识图谱 KV 草稿文件，用于丰富 build_in_cangjie 的知识库。

用法:
  python3 scripts/extract/extract_compiler_diags.py \
    --compiler-dir /path/to/cangjie_compiler \
    [--output-dir knowledge/graph/draft] \
    [--dry-run]

输出:
  knowledge/graph/draft/C055-*.kv     — 自动生成的知识条目草稿
  knowledge/graph/draft/import_report.txt — 导入报告
"""

import os
import sys
import re
import json
from datetime import datetime

# 确保 scripts/ 在搜索路径
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.normpath(os.path.join(SCRIPT_DIR, "..", ".."))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "scripts"))

from cjc.utils import print_status, format_step, timestamp, save_yaml


# ============================================================
#  诊断源文件扫描
# ============================================================

# 编译器诊断源文件列表（相对于编译器根目录）
DIAG_SOURCE_FILES = [
    "src/Lex/LexerDiag.cpp",
    "src/Parse/ParserDiag.cpp",
    "src/Parse/NativeFFI/Java/ParserDiag.cpp",
    "src/Parse/NativeFFI/ObjC/ParserDiag.cpp",
    "src/Sema/Diags.cpp",
    "src/Sema/Diags.h",
    "src/Sema/TypeCheckExpr/Diags.cpp",
    "src/Modules/ModulesDiag.cpp",
    "src/Basic/MacroCallDiagInfo.cpp",
    "src/Basic/DiagnosticEngine.cpp",
]

# 诊断标识符前缀到知识图谱分类的映射
CATEGORY_MAP = {
    "lex": "compile",
    "parse": "compile",
    "DiagMismatched": "compile",
    "DiagRedefinition": "compile",
    "DiagOverride": "compile",
    "DiagInherit": "compile",
    "DiagAssign": "compile",
    "DiagImmutable": "compile",
    "DiagOverride": "compile",
    "DiagUnableToInfer": "compile",
    "DiagWrongNumberOf": "compile",
    "DiagGeneric": "compile",
    "DiagAmbiguous": "compile",
    "DiagNeedNamed": "compile",
    "DiagPackage": "dependency",
    "DiagLowerAccess": "compile",
    "DiagPattern": "compile",
    "DiagUseClosure": "compile",
    "modules": "dependency",
    "macro": "compile",
    "DiagStatic": "link",
    "DiagFor": "compile",
}

# 严重度映射
SEVERITY_MAP = {
    "lex": "error",
    "parse": "error",
    "DiagMismatched": "error",
    "DiagRedefinition": "error",
    "DiagOverride": "error",
    "DiagInherit": "error",
    "DiagAmbiguous": "error",
    "DiagUnableToInfer": "error",
    "DiagWrongNumberOf": "error",
    "DiagImmutable": "error",
    "DiagAssign": "error",
    "DiagPackage": "error",
    "modules": "error",
    "macro": "error",
    "DiagNeedNamed": "warning",
    "DiagLowerAccess": "warning",
    "DiagPattern": "warning",
    "DiagUseClosure": "warning",
    "DiagGeneric": "error",
    "DiagFor": "warning",
}

# 已知已有的知识图谱条目（避免重复生成）
KNOWN_ENTRIES = {
    "unresolved", "type mismatch", "cannot find", "duplicate definition",
    "missing return", "incompatible types", "cannot infer", "let variable is immutable",
    "missing import", "package not found", "dead code", "unused variable",
    "unused import", "sealed class", "override", "abstract method", "private access",
    "generic constraint", "pattern match", "try expression", "unsafe expression",
    "macro expansion", "circular dependency", "enum parameterized",
    "undefined symbol", "cannot find -l", "multiple definition", "relocation truncated",
    "version mismatch", "platform not supported", "library not valid",
    "cannot find system header", "path too long", "line ending",
    "architecture mismatch", "dependency version", "git dependency",
    "path dependency", "transitive dependency", "stdx version",
    "deprecated", "cjpm build", "cjpm run", "cjfmt", "cjlint",
    "build script", "coverage below", "nullpointer", "indexoutofbounds",
    "outofmemory", "stackoverflow", "assertion", "io exception",
    "timeout exceeded",
}


def find_compiler_dir():
    """尝试自动定位 cangjie_compiler 目录"""
    candidates = [
        os.path.join(PROJECT_ROOT, "references", "cangjie_compiler"),
        os.path.join(os.path.dirname(PROJECT_ROOT), "cangjie_compiler"),
        os.path.expanduser("~/.cangjie/cangjie_compiler"),
    ]
    for c in candidates:
        if os.path.isdir(c):
            return c
    return None


def scan_error_messages(compiler_dir):
    """扫描诊断源文件，提取错误标识符和错误消息字符串
    
    Returns:
        list[dict]: [{id, title, category, severity, match_keywords, source_file, source_function}, ...]
    """
    results = []
    seen = set()  # 去重
    
    for rel_path in DIAG_SOURCE_FILES:
        full_path = os.path.join(compiler_dir, rel_path)
        if not os.path.isfile(full_path):
            continue
        
        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        
        # === 提取 DiagKindRefactor 标识符 ===
        refactor_ids = re.findall(r'DiagKindRefactor::([a-z_]+)', content)
        for rid in refactor_ids:
            if rid in seen:
                continue
            seen.add(rid)
            
            # 解析标识符
            # 例如: lex_unterminated_string → ("lex", "unterminated string")
            #       parse_expected_expression → ("parse", "expected expression")
            parts = rid.split("_", 1)
            prefix = parts[0] if len(parts) > 0 else ""
            name = parts[1] if len(parts) > 1 else rid
            
            # 生成标题
            title = name.replace("_", " ")
            
            # 生成匹配关键词
            keywords = name.replace("_", ", ")
            
            # 确定分类和严重度
            cat = CATEGORY_MAP.get(prefix, "compile")
            sev = SEVERITY_MAP.get(prefix, "error")
            
            # 检查是否已存在
            if any(kw in " ".join(KNOWN_ENTRIES) for kw in keywords.split(", ")[:3]):
                continue
            
            results.append({
                "id": rid,
                "title": f"{prefix}: {title}",
                "category": cat,
                "severity": sev,
                "match_keywords": keywords,
                "source_file": rel_path,
                "source_function": f"DiagKindRefactor::{rid}",
            })
        
        # === 提取 Sema Diag 函数调用中的错误消息字符串 ===
        # 匹配 DiagBlah(...) 中的双引号字符串
        diag_funcs = re.findall(r'(Diag[A-Z][a-zA-Z]*)\(', content)
        for func in set(diag_funcs):
            if func in seen:
                continue
            seen.add(func)
            
            # 尝试从函数名提取关键词
            # DiagMismatchedTypes → "mismatched types"
            # DiagWrongNumberOfArguments → "wrong number of arguments"
            name_part = func.replace("Diag", "")
            # 驼峰转下划线
            name_snake = re.sub(r'([A-Z])', r'_\1', name_part).lower().strip('_')
            keywords = name_snake.replace("_", ", ")
            
            prefix = name_snake.split("_")[0] if "_" in name_snake else "compile"
            cat = CATEGORY_MAP.get(prefix, CATEGORY_MAP.get(name_snake.split("_")[0], "compile"))
            sev = SEVERITY_MAP.get(prefix, SEVERITY_MAP.get(name_snake.split("_")[0], "error"))
            title = name_snake.replace("_", " ")
            
            if any(kw in " ".join(KNOWN_ENTRIES) for kw in keywords.split(", ")[:3]):
                continue
            
            results.append({
                "id": func,
                "title": title,
                "category": cat,
                "severity": sev,
                "match_keywords": keywords,
                "source_file": rel_path,
                "source_function": func,
            })
    
    return results


def generate_kv_entry(entry, entry_id):
    """根据提取的信息生成 KV 知识条目
    
    Args:
        entry: 从 Diag 源码提取的条目信息
        entry_id: 分配的 C 编号 (如 C055)
    
    Returns:
        dict: KV 格式的知识条目
    """
    source = entry["source_function"]
    
    # 尝试生成有意义的根因和解决方案
    keywords_list = entry["match_keywords"].split(", ")
    keywords_str = ", ".join(keywords_list[:5])
    
    root_cause_map = {
        "lex": "编译器词法分析阶段遇到无法识别的字符序列或非法的字面量格式。",
        "parse": "编译器语法分析阶段检测到代码结构不符合仓颉语法规则。",
        "DiagMismatched": "类型检查发现表达式或声明的类型与预期类型不匹配。",
        "DiagRedefinition": "在同一个作用域内重复定义了相同的符号名称。",
        "DiagOverride": "子类方法重写时违反了父类方法的签名约束。",
        "DiagInherit": "继承关系违反了仓颉语言的继承规则（如 sealed 类）。",
        "DiagImmutable": "尝试修改不可变（let）绑定的值。",
        "DiagUnableToInfer": "编译器无法从上下文中推断出类型，需要显式类型标注。",
        "DiagWrongNumberOf": "函数调用时提供的参数数量与函数声明不匹配。",
        "DiagAmbiguous": "符号引用存在歧义，多个候选定义匹配。",
        "DiagPackage": "包/模块引用无法解析，可能路径错误或未导入。",
        "DiagGeneric": "泛型类型参数不满足 where 约束。",
        "DiagNeedNamed": "函数需要具名参数调用。",
    }
    
    for prefix, root_cause in root_cause_map.items():
        if entry["id"].startswith(prefix):
            break
    else:
        root_cause = f"编译器 {entry['source_file']} 模块诊断报告了错误: {entry['title']}"
    
    solution_map = {
        "lex": "检查代码中的字面量格式是否正确，确保字符串、数字、标识符符合仓颉语法规范。",
        "parse": "检查语法结构是否正确，参考仓颉语言开发指南中对应语法章节。",
        "DiagMismatched": "检查表达式类型，确保赋值/传参类型兼容。可使用显式类型转换或调整变量类型。",
        "DiagRedefinition": "移除重复定义，或使用不同的命名空间/作用域隔离。",
        "DiagOverride": "检查子类方法签名（参数类型、数量、返回值）是否与父类完全匹配。",
        "DiagInherit": "检查类的继承修饰符（sealed/final），确认继承关系符合语言规则。",
        "DiagImmutable": "将 let 声明改为 var 声明，或创建新的变量保存修改后的值。",
        "DiagUnableToInfer": "为变量或泛型类型参数添加显式的类型标注。",
        "DiagWrongNumberOf": "检查函数声明和调用处参数数量是否一致，确保提供了所有必需参数。",
        "DiagAmbiguous": "使用完整限定名来消除歧义，或通过 import 明确指定引用来源。",
        "DiagPackage": "检查 cjpm.toml 中的依赖配置，确认包路径正确且已下载。",
        "DiagGeneric": "检查泛型参数是否满足 where 子句中定义的所有约束条件。",
    }
    
    for prefix, solution in solution_map.items():
        if entry["id"].startswith(prefix):
            break
    else:
        solution = f"分析编译器诊断输出，定位到 {entry['title']} 相关问题并修复。"
    
    kv = {
        "id": entry_id,
        "title": entry["title"],
        "category": entry["category"],
        "severity": entry["severity"],
        "match_keywords": keywords_str,
        "root_cause": root_cause,
        "solution": solution,
        "verify": f"cjpm build --clean",
        "compiler_source": source,
        "extracted_from": entry["source_file"],
        "principles": ["P001"],
    }
    
    return kv


def generate_kv_id(index, existing_ids):
    """生成下一个可用的 C 编号"""
    for n in range(index + 1, 1000):
        cid = f"C{n:03d}"
        if cid not in existing_ids:
            return cid
    return f"C{index + 1:03d}"


def main():
    import argparse
    
    parser = argparse.ArgumentParser(description="从 cangjie_compiler Diag 源码提取错误模式")
    parser.add_argument("--compiler-dir", help="cangjie_compiler 目录路径", default=None)
    parser.add_argument("--output-dir", default=os.path.join(PROJECT_ROOT, "knowledge", "graph", "draft"),
                        help="知识条目输出目录")
    parser.add_argument("--dry-run", action="store_true", help="仅打印，不写入文件")
    
    args = parser.parse_args()
    
    # 定位编译器目录
    compiler_dir = args.compiler_dir or find_compiler_dir()
    if not compiler_dir or not os.path.isdir(compiler_dir):
        print_status(f"❌ 未找到 cangjie_compiler 目录", "ERROR")
        print("   请通过 --compiler-dir 指定路径，或将其克隆到:")
        print(f"   {os.path.join(PROJECT_ROOT, 'references', 'cangjie_compiler')}")
        sys.exit(1)
    
    print(format_step("从 cangjie_compiler 提取错误模式"))
    print_status(f"编译器目录: {compiler_dir}", "INFO")
    
    # 1. 扫描诊断源文件
    print_status("扫描诊断源文件...", "STEP")
    entries = scan_error_messages(compiler_dir)
    print_status(f"提取到 {len(entries)} 个独特诊断模式", "OK")
    
    # 2. 按分类统计
    from collections import Counter
    cat_counts = Counter(e["category"] for e in entries)
    print("\n分类统计:")
    for cat, count in cat_counts.most_common():
        print(f"  {cat}: {count}")
    
    # 3. 加载现有知识图谱 ID，避免冲突
    existing_ids = set()
    graph_dir = os.path.join(PROJECT_ROOT, "knowledge", "graph")
    if os.path.isdir(graph_dir):
        for f in os.listdir(graph_dir):
            if f.endswith(".kv") and f[0].isalpha():
                existing_ids.add(f.replace(".kv", ""))
    
    print_status(f"现有知识条目: {len(existing_ids)}", "INFO")
    
    # 4. 过滤掉已存在的模式
    from cjc.engine_v2 import _load_index
    existing_patterns = set()
    try:
        index = _load_index()
        for e in index:
            keywords = e.get("match_keywords", "").lower()
            for kw in keywords.split(","):
                existing_patterns.add(kw.strip().strip('"'))
    except Exception as e:
        import sys
        print(f"[warn] 加载已有索引失败: {e}", file=sys.stderr)
    
    # 对每个提取的条目，检查是否已存在
    new_entries = []
    for e in entries:
        keywords_set = set(k.strip().lower() for k in e["match_keywords"].split(","))
        if keywords_set & existing_patterns:
            overlap = keywords_set & existing_patterns
            if len(overlap) >= 2:  # 至少 2 个关键词重叠才视为重复
                continue
        new_entries.append(e)
    
    print_status(f"新诊断模式（待导入）: {len(new_entries)}", "OK" if new_entries else "INFO")
    
    # 5. 生成 KV 文件
    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)
    
    next_index = 55  # C055 开始
    generated = 0
    
    for i, entry in enumerate(new_entries):
        cid = generate_kv_id(next_index, existing_ids)
        kv = generate_kv_entry(entry, cid)
        
        kv_path = os.path.join(output_dir, f"{cid}.kv")
        
        if args.dry_run:
            print(f"  [DRY-RUN] {cid}: {kv['title']} ({kv['category']})")
        else:
            save_yaml(kv_path, kv)
            print(f"  ✅ {cid}: {kv['title']} → {kv_path}")
        
        existing_ids.add(cid)
        next_index = int(cid[1:]) + 1
        generated += 1
    
    # 6. 生成导入报告
    if not args.dry_run and generated > 0:
        report = (
            f"# 编译器诊断导入报告\n"
            f"时间: {timestamp()}\n"
            f"来源: {compiler_dir}\n"
            f"提取: {len(entries)} 个诊断模式\n"
            f"已导入: {generated} 个新条目\n"
            f"跳过(已存在): {len(entries) - generated} 个\n"
            f"\n## 导入条目\n"
        )
        for i, entry in enumerate(new_entries[:generated]):
            cid = f"C{next_index - generated + i:03d}" if i < generated else "?"
            report += f"- {cid}: {entry['title']} ({entry['source_function']})\n"
        
        report_path = os.path.join(output_dir, "import_report.txt")
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report)
        print_status(f"导入报告: {report_path}", "OK")
    
    print(f"\n{'─' * 60}")
    print(f"  总计: {len(entries)} 个诊断模式 | 新导入: {generated} 个")
    print(f"  输出: {output_dir}/")
    print(f"{'─' * 60}")
    
    print(f"\n下一步:")
    print(f"  1. 检查生成的 KV 草稿: ls {output_dir}/")
    print(f"  2. 提升为正式条目: cjc-run.py graph promote C055")
    print(f"  3. 重建索引后校验: cjc-run.py graph validate")


if __name__ == "__main__":
    main()
