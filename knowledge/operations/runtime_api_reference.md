# 仓颉运行时 API 参考 — release/1.0

> **对齐源**: [cangjie_runtime](https://gitcode.com/Cangjie/cangjie_runtime/tree/release/1.0)
> **更新日期**: 2026-07-03
> **用途**: build_in_cangjie 知识图谱、预扫描、corpus_rag 的权威 API 参考

---

## 运行时架构

```
cangjie_runtime/ (release/1.0)
├── runtime/                      # 仓颉运行时 (CJNative 后端)
│   └── src/
│       ├── Base/                 # 日志等基础能力
│       ├── CJThread/             # 仓颉线程管理 (轻量级协程调度)
│       ├── Common/               # 通用模块
│       ├── Concurrency/          # 并发管理
│       ├── CpuProfiler/          # CPU 采集
│       ├── Demangler/            # 符号去混淆
│       ├── Exception/            # 异常处理 (Exception + Error)
│       ├── Heap/                 # 全并发 GC 内存管理
│       ├── Inspector/            # DFX 调试工具
│       ├── Loader/               # 包加载器 (支持反射)
│       ├── Mutator/              # GC 与业务线程同步
│       ├── ObjectModel/          # 仓颉对象模型
│       ├── Signal/               # 信号管理
│       ├── StackMap/             # 回栈元数据分析
│       ├── Sync/                 # 同步原语
│       ├── UnwindStack/          # 基于 frame pointer 栈回溯
│       ├── Utils/                # 工具类
│       ├── arch/                 # 硬件平台适配
│       └── os/                   # 操作系统适配
│
└── stdlib/libs/std/              # 仓颉标准库
    ├── argopt/                   # 命令行参数解析
    ├── ast/                      # 语法解析器 (基于 flatbuffers)
    ├── binary/                   # 字节序转换
    ├── collection/               # 数据结构 (Array/List/HashMap/Set/Tree)
    ├── console/                  # stdin/stdout/stderr
    ├── convert/                  # 字符串类型转换
    ├── core/                     # 核心包 (基础类型/宏)
    ├── crypto/                   # 对称加解密 + 摘要算法 (HMAC等)
    ├── database/                 # 数据库访问
    ├── deriving/                 # 宏自动生成接口实现
    ├── env/                      # 进程信息
    ├── fs/                       # 文件系统操作
    ├── io/                       # 输入输出流
    ├── math/                     # 数学运算
    ├── net/                      # TCP/UDP/HTTP 网络通信
    ├── objectpool/               # 对象缓存
    ├── overflow/                 # 溢出处理
    ├── posix/                    # POSIX 系统调用 (跨平台)
    ├── process/                  # 进程管理
    ├── random/                   # 伪随机数生成
    ├── ref/                      # 弱引用
    ├── reflect/                  # 反射
    ├── regex/                    # 正则表达式 (PCRE2)
    ├── runtime/                  # 运行时交互
    ├── sort/                     # 排序
    ├── sync/                     # 并发编程 (互斥锁/信号量/条件变量)
    ├── time/                     # 时间与日期
    ├── unicode/                  # Unicode 字符处理
    └── unittest/                 # 单元测试
```

---

## 关键依赖

| 组件 | 用途 | 方式 |
|------|------|------|
| libboundscheck | 运行时+标准库 | 源码集成到二进制 |
| OpenSSL | 运行时 (TLS/crypto) | 动态链接系统库 |
| PCRE2 | 标准库 regex | 源码集成到二进制 |
| flatbuffers | 标准库 ast | 源码集成到二进制 |

---

## 构建约束

| 平台 | 构建支持 | 运行支持 |
|------|:------:|:------:|
| Linux | ✅ 原生 | ✅ |
| macOS | ✅ 原生 | ✅ |
| Windows | ✅ 交叉编译 (Linux→Win) | ✅ |
| OpenHarmony | ✅ 交叉编译 | ✅ |

---

## build_in_cangjie 对齐清单

- [x] corpus_rag.py: STD_MODULES 列表对齐 30 个模块
- [x] corpus_rag.py: 搜索权重对齐模块优先级
- [x] engine_v2.py: RAG 兜底注释对齐 runtime release/1.0
- [x] pre_scan.py: ffi/stdx 检查覆盖 PCRE2/OpenSSL/flatbuffers
- [ ] PORTS_PLAN: 移植库标注是否需要 FFI (OpenSSL/PCRE2/flatbuffers)
- [ ] knowledge graph: 错误码 C528-C530 对齐 runtime 模块分类
