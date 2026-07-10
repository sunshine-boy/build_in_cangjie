#!/usr/bin/env python3
"""安全补充类型注解 — 仅修改单行 def 签名，确保不改坏任何文件"""

import re
import os
import sys

CJC_DIR = os.path.join(os.path.dirname(__file__), "..", "scripts", "cjc")

# 安全参数名→类型映射（仅确凿无疑的）
SAFE_TYPES = {
    'project_id': 'str', 'version': 'str', 'ver_path': 'str', 'src_dir': 'str',
    'build_dir': 'str', 'src_hash': 'str', 'manifest': 'dict', 'ctx': 'dict',
    'args': 'list', 'step_key': 'str', 'timeout': 'int', 'retries': 'int',
    'capture': 'bool', 'cmd': 'str', 'cwd': 'str', 'data': 'dict',
    'content': 'str', 'text': 'str', 'filepath': 'str', 'path': 'str',
    'key': 'str', 'name': 'str', 'config': 'dict', 'entry': 'dict',
    'results': 'dict', 'result': 'dict', 'status': 'str', 'title': 'str',
    'error': 'str', 'message': 'str', 'platform': 'str', 'check_g5': 'bool',
    'enable_rag': 'bool', 'entry_id': 'str', 'category': 'str',
    'severity': 'str', 'description': 'str', 'body': 'str', 'head': 'str',
    'base': 'str', 'url': 'str', 'output': 'str', 'branch': 'str',
    'branch_name': 'str', 'remote_url': 'str', 'owner': 'str', 'repo': 'str',
    'token': 'str', 'tag': 'str', 'file_path': 'str', 'msg': 'str',
    'error_msg': 'str', 'src_hash': 'str',
}


def safe_annotate(content: str) -> str:
    """为单行 def 签名补充安全类型注解"""
    lines = content.split('\n')
    modified = []
    in_docstring = False
    changed = 0

    for line in lines:
        stripped = line.strip()

        # 跟踪文档字符串状态
        if stripped.count('"""') % 2 == 1 or stripped.count("'''") % 2 == 1:
            in_docstring = not in_docstring

        # 只处理单行 def 定义（函数体不在同一行）
        m = re.match(r'^(\s*)def (\w+)\(([^)]*)\):\s*$', line)
        if not m or in_docstring:
            modified.append(line)
            continue

        indent, func_name, params_str = m.group(1), m.group(2), m.group(3).strip()

        # 跳过已经全部有注解的函数
        if params_str and all(':' in p.strip() for p in params_str.split(',') if p.strip() and not p.strip().startswith('*')):
            modified.append(line)
            continue

        # 解析参数
        new_params = []
        all_annotated = True
        for p in params_str.split(','):
            p = p.strip()
            if not p or p.startswith('*'):
                new_params.append(p)
                continue
            if ':' in p:
                new_params.append(p)  # 已有注解，保留
                continue
            if p in ('self', 'cls'):
                new_params.append(p)
                continue
            if p in SAFE_TYPES:
                new_params.append(f"{p}: {SAFE_TYPES[p]}")
            else:
                new_params.append(p)
                all_annotated = False

        # 构建新行
        new_params_str = ', '.join(new_params)
        new_line = f"{indent}def {func_name}({new_params_str}):"

        if new_line != line:
            changed += 1
            modified.append(new_line)

            # 也添加 -> None 返回类型（如果下一行是 docstring 或注释）
            idx = len(modified) - 1
            if idx + 1 < len(lines):
                next_line = lines[idx + 1].strip()
                if next_line.startswith('"""') or next_line.startswith("'''") or next_line.startswith('#'):
                    modified[idx] = new_line.rstrip(':') + ' -> None:'
        else:
            modified.append(line)

    return '\n'.join(lines) if changed == 0 else '\n'.join(modified)


def main():
    count = 0
    for fname in sorted(os.listdir(CJC_DIR)):
        if not fname.endswith('.py') or fname.startswith('_'):
            continue
        fpath = os.path.join(CJC_DIR, fname)
        with open(fpath, 'r', encoding='utf-8') as f:
            original = f.read()

        modified = safe_annotate(original)
        if modified == original:
            continue

        # 验证语法
        try:
            compile(modified, fpath, 'exec')
        except SyntaxError as e:
            print(f"  ❌ {fname}: 语法错误，跳过")
            continue

        # 统计变化
        old_typed = len(re.findall(r'def \w+\([^)]*\)\s*->', original))
        new_typed = len(re.findall(r'def \w+\([^)]*\)\s*->', modified))
        old_pcount = len(re.findall(r': \w+', original))
        new_pcount = len(re.findall(r': \w+', modified))

        with open(fpath, 'w', encoding='utf-8') as f:
            f.write(modified)

        count += 1
        gain = new_typed - old_typed
        pgain = new_pcount - old_pcount
        print(f"  ✅ {fname}: 返回注解 {old_typed}→{new_typed} (+{gain}), 参数注解 +{pgain}")

    if count == 0:
        print("  无需修改")
    else:
        print(f"\n  修改了 {count} 个文件")


if __name__ == '__main__':
    main()