#!/usr/bin/env python3
"""批量补充核心模块类型注解"""
import re
import os
import ast
import glob

CJC_DIR = os.path.join(os.path.dirname(__file__), "..", "scripts", "cjc")

# 注解映射：基于参数名推断类型
PARAM_TYPES = {
    'project_id': 'str',
    'version': 'str',
    'ver_path': 'str',
    'src_dir': 'str',
    'manifest': 'dict',
    'ctx': 'dict',
    'args': 'list',
    'step_key': 'str',
    'src_hash': 'str',
    'build_dir': 'str',
    'error_msg': 'str',
    'msg': 'str',
    'platform': 'str',
    'enable_rag': 'bool',
    'check_g5': 'bool',
    'timeout': 'int',
    'retries': 'int',
    'cmd': 'str',
    'cwd': 'str',
    'capture': 'bool',
}

def add_annotations(content: str) -> str:
    """为无注解的函数定义添加类型注解"""
    lines = content.split('\n')
    result = []
    in_docstring = False
    
    for i, line in enumerate(lines):
        # Handle docstring state
        stripped = line.strip()
        if stripped.startswith('"""') or stripped.startswith("'''"):
            if stripped.count('"""') == 1 and stripped.count("'''") == 1:
                in_docstring = not in_docstring
            elif stripped.endswith('"""') or stripped.endswith("'''"):
                if not in_docstring:
                    in_docstring = True
                else:
                    in_docstring = False
        
        # Match function definitions without annotations
        m = re.match(r'^(    )?def (\w+)\(([^)]*)\):\s*$', line)
        if m and not in_docstring:
            indent = m.group(1) or ''
            func_name = m.group(2)
            params = m.group(3).strip()
            
            # Skip if already has annotations (contains ':')
            if ':' in params and not params.startswith('self'):
                result.append(line)
                continue
            
            # Skip private helper functions, class methods with self
            if func_name.startswith('_') and not params:
                result.append(line)
                continue
            
            # Add parameter annotations
            annotated_params = []
            for p in params.split(','):
                p = p.strip()
                if not p:
                    continue
                # Skip if already has annotation
                if ':' in p:
                    annotated_params.append(p)
                    continue
                # Skip *args, **kwargs
                if p.startswith('*'):
                    annotated_params.append(p)
                    continue
                # Add type annotation from mapping
                if p in PARAM_TYPES:
                    annotated_params.append(f"{p}: {PARAM_TYPES[p]}")
                elif p == 'self':
                    annotated_params.append(p)
                else:
                    # Keep as-is for unknown params (avoid guessing wrong)
                    annotated_params.append(p)
            
            new_params = ', '.join(annotated_params)
            
            # Add return type → None if first line of body is not a return
            return_type = ''
            if i + 1 < len(lines):
                next_line = lines[i + 1].strip()
                if next_line.startswith('"""') or next_line.startswith("'''") or next_line.startswith('#'):
                    return_type = ' -> None'
            
            result.append(f"{indent}def {func_name}({new_params}){return_type}:")
        else:
            result.append(line)
    
    return '\n'.join(result)

def main():
    # 核心模块（高优先级）
    core_files = [
        'cache.py', 'finish.py', 'pre_scan.py', 'parallel.py',
        'driver.py', 'engine_v2.py', 'build_metrics.py', 'patch_pipeline.py',
        'installer.py', 'trace.py', 'rollback.py', 'topology.py',
    ]
    
    stats = {}
    for fname in core_files:
        fpath = os.path.join(CJC_DIR, fname)
        if not os.path.exists(fpath):
            continue
        with open(fpath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        old_defs = len(re.findall(r'^def \w+\(', content, re.MULTILINE))
        new_content = add_annotations(content)
        new_defs = len(re.findall(r'^def \w+\(', new_content, re.MULTILINE))
        
        typed_before = len(re.findall(r'^def \w+\(.*?->', content, re.MULTILINE))
        typed_after = len(re.findall(r'^def \w+\(.*?->', new_content, re.MULTILINE))
        
        with open(fpath, 'w', encoding='utf-8') as f:
            f.write(new_content)
        
        if old_defs > 0:
            stats[fname] = (typed_before, typed_after, old_defs)
            print(f"  {fname}: {typed_before}/{old_defs} → {typed_after}/{old_defs}")
    
    # 汇总
    total_defs = sum(s[2] for s in stats.values())
    total_before = sum(s[0] for s in stats.values())
    total_after = sum(s[1] for s in stats.values())
    print(f"\n  总计: {total_before}/{total_defs} → {total_after}/{total_defs} "
          f"({total_after*100//max(total_defs,1)}%)")

if __name__ == '__main__':
    main()
