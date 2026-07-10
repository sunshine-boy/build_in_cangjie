# build_in_cangjie archives 目录结构规范

> 基于 [Cangjie-TPC 项目相关规范](https://atomgit.com/Cangjie-TPC/TPC-Resource/blob/main/Cangjie-TPC-Rules/Cangjie-TPC%E9%A1%B9%E7%9B%AE%E7%9B%B8%E5%85%B3%E8%A7%84%E8%8C%83.md)
> 及 [TPC-Compare.md](https://atomgit.com/Cangjie-TPC/TPC-Resource/blob/main/TPC-Compare.md) 官方约束制定

---

## 1. 顶层组织：按首字母分组

```
archives/
├── a/                    # A 开头库 (6 个)
├── b/                    # B 开头库 (3 个)
├── c/                    # C 开头库 (14 个)
├── d/                    # D 开头库 (6 个)
├── e/                    # E 开头库 (5 个)
├── f/                    # F 开头库 (6 个)
├── g/                    # G 开头库 (2 个)
├── h/                    # H 开头库 (3 个)
├── i/                    # I 开头库 (6 个)
├── j/                    # J 开头库 (1 个)
├── k/                    # K 开头库 (1 个)
├── l/                    # L 开头库 (6 个)
├── m/                    # M 开头库 (10 个)
├── n/                    # N 开头库 (3 个)
├── o/                    # O 开头库 (1 个)
├── p/                    # P 开头库 (9 个)
├── q/                    # Q 开头库 (2 个)
├── r/                    # R 开头库 (5 个)
├── s/                    # S 开头库 (9 个)
├── t/                    # T 开头库 (3 个)
├── u/                    # U 开头库 (2 个)
├── v/                    # V 开头库 (3 个)
├── w/                    # W 开头库 (1 个)
├── x/                    # X 开头库 (3 个)
├── y/                    # Y 开头库 (1 个)
├── z/                    # Z 开头库 (2 个)
└── standard/             # 标准库 (仓颉标准库已覆盖的功能)
```

**规则**：取库名的第一个字母（小写）作为分组目录。空目录放置 `.gitkeep` 占位文件。

---

## 2. 库级目录：TPC 命名规范

```
archives/{first_letter}/{library_name}/
├── manifest.yaml         # 项目级构建清单
├── {version}/            # 版本目录
│   ├── manifest.yaml     # 版本级构建清单 (含 TPC 规范字段)
│   ├── README.md         # 项目说明
│   ├── notes.md          # 构建笔记
│   ├── packaging/        # 打包产物 (.gitignored)
│   ├── patches/          # 补丁文件 (.gitignored)
│   └── reports/          # 构建报告 (.gitignored)
└── ...
```

### 2.1 TPC 库命名规范

| 命名模式 | 示例 | 说明 |
|----------|------|------|
| `xxx4cj` | `apng4cj`, `zip4cj`, `mime4cj`, `httpclient4cj` | 仓颉原生实现的三方库 |
| `xxx-ffi` | `crypto-ffi`, `xml-ffi`, `bzip2-ffi`, `formula-ffi` | 基于 C 库的 FFI 封装 |
| `xxx-cj` | `log-cj`, `protobuf-cj`, `refresh-layout-cj` | 鸿蒙/Cangjie 特化版本 |
| 直接名称 | `droplet`, `flowable`, `scientific`, `ini` | 直接使用上游库名 |

**约束**：
- 只能由小写字母、数字、`_` 和 `-` 组成
- 总长度 ≤ 128 个字符
- 必须以字母开头
- 不能是仓颉关键字

### 2.2 版本号命名

| 版本类型 | 格式 | 示例 |
|----------|------|------|
| 正式版 | `主版本.次版本.修订版本` | `1.0.0` |
| 候选版 | `主版本.次版本.修订版本-rc` | `1.0.0-rc1` |
| 孵化期 | `< 1.0.0` | `0.1.0` |

---

## 3. manifest.yaml 字段规范

### 3.1 项目级 (`{library}/manifest.yaml`)

```yaml
# 必填
name: hello4cj                    # TPC 库名称
id: h/hello4cj                    # 分类路径 ({letter}/{name})
description: '仓颉语言示例项目'     # 功能描述
license: Apache-2.0               # 推荐 Apache 2.0
cangjie_version: '1.0.5'         # 支持的仓颉版本
platforms: [macos, linux, windows, harmonyos]  # 支持平台
repo_url: 'https://atomgit.com/...'
tags: [示例]                       # 标签
category: 示例                     # 功能分类 (见 §4)

# 构建状态
build_status: registered          # registered | building | built | failed
```

### 3.2 版本级 (`{library}/{version}/manifest.yaml`)

```yaml
version: '0.1.0'
build_status: registered
cangjie_version: '1.0.5'
stdx_version: '0.1.0'
dependencies: []

# TPC 规范字段 (必填)
tpc:
  release: 'v0.1.0'              # 发布版本号
  cjc: '1.0.5'                  # 仓颉编译器版本
  cjcov: pending                 # 单元测试覆盖率 (pending | 百分比)
  state: 孵化                    # 项目状态 (孵化 | 毕业)
  domain: HOS                    # 适用领域 (HOS | Cloud | AI | ...)

# 质量门禁
quality_gates:
  G0: pending    # 干净构建
  G1: pending    # 构建产物完整性
  G2: pending    # 功能可用
  G3: pending    # 可移植性
  G4: pending    # 档案完整性
```

---

## 4. 功能分类体系 (23 类)

| 类别 | 数量 | 覆盖库示例 |
|------|------|-----------|
| **工具类** | 17 | `zip4cj`, `chardet4cj`, `uuid4cj`, `json4cj`, `pinyin4cj` |
| **UI类** | 18 | `chart4cj`, `list-view-cj`, `banner4cj`, `wheel-picker-cj` |
| **数据解析** | 12 | `yaml4cj`, `protobuf-cj`, `toml4cj`, `csv4cj`, `xml-ffi` |
| **图像处理** | 10 | `qrcode4cj`, `svg4cj`, `droplet`, `gifdrawable4cj` |
| **安全类** | 9 | `crypto-ffi`, `jwt4cj`, `oauth4cj`, `pkcs`, `md5-cj` |
| **算法类** | 8 | `flexSearch4cj`, `ahocorasick4cj`, `leven4cj`, `metaphone4cj` |
| **网络** | 8 | `httpclient4cj`, `rpc4cj`, `ntp4cj`, `mqtt4cj`, `download4cj` |
| **动画类** | 7 | `lottie4cj`, `apng4cj`, `rebound4cj`, `svga-cj`, `shimmer4cj` |
| **开发者类** | 5 | `markdown4cj`, `commonmark4cj`, `prism4cj`, `Editor4cj` |
| **音视频** | 4 | `ijkplayer4cj`, `mp4parser4cj`, `mp3tag4cj`, `videocache4cj` |
| **数据存储** | 3 | `kv4cj`, `disklrucache4cj`, `memorycache` |
| **数据封装传递** | 3 | `eventbus4cj`, `fast-eventbus-cj`, `mqtt4cj` |
| **基础设施** | 2 | `io4cj`, `mime4cj` |
| **科学计算** | 2 | `matrix4cj`, `scientific` |
| **日志类** | 1 | `log-cj` |
| **字符编码** | 1 | `charset4cj` |
| **数据库框架** | 1 | `dataORM4cj` |
| **任务调度** | 1 | `quartz4cj` |
| **编程框架** | 1 | `flowable` |

---

## 5. 完整 TPC 库清单 (113 个, 去重)

### a/ — 6 个
| 库名 | 分类 |
|------|------|
| adler4cj | 工具类 |
| ahocorasick4cj | 算法类 |
| amount-input-text-cj | UI类 |
| apng4cj | 动画类 |
| asn1-cj | 数据解析 |
| autofit-textview-cj | UI类 |

### b/ — 3 个
| 库名 | 分类 |
|------|------|
| banner4cj | 动画类 |
| bullet-screen-cj | UI类 |
| bzip2-ffi | 工具类 |

### c/ — 14 个
| 库名 | 分类 |
|------|------|
| caverphone4cj | 算法类 |
| cbor4cj | 数据解析 |
| chardet4cj | 工具类 |
| charset4cj | 字符编码 |
| chart4cj | UI类 |
| chat4cj | 网络 |
| checksum4cj | 安全类 |
| circle-image-view-cj | 图像处理 |
| circle-indicator-cj | UI类 |
| commonmark4cj | 开发者类 |
| compare-versions-cj | 工具类 |
| compress4cj | 工具类 |
| crypto-ffi | 安全类 |
| csv4cj | 数据解析 |

### d/ — 6 个
| 库名 | 分类 |
|------|------|
| dataORM4cj | 数据库框架 |
| diffutils4cj | 工具类 |
| disklrucache4cj | 数据存储 |
| download4cj | 网络 |
| droplet | 图像处理 |
| droplet-transformations | 图像处理 |

### e/ — 5 个
| 库名 | 分类 |
|------|------|
| easing-functions-cj | 动画类 |
| easy-loading-cj | UI类 |
| easy-relpace-cj | 算法类 |
| Editor4cj | 开发者类 |
| eventbus4cj | 数据封装传递 |

### f/ — 6 个
| 库名 | 分类 |
|------|------|
| fast-compress-cj | 工具类 |
| fast-eventbus-cj | 数据封装传递 |
| flexSearch4cj | 算法类 |
| floating-menu-cj | UI类 |
| flowable | 编程框架 |
| formula-ffi | 开发者类 |

### g/ — 2 个
| 库名 | 分类 |
|------|------|
| gifdrawable4cj | 图像处理 |
| gv-code-cj | UI类 |

### h/ — 4 个
| 库名 | 分类 |
|------|------|
| hello4cj | 示例 ✅ |
| hibase32-cj | 算法类 |
| html4cj | 数据解析 |
| httpclient4cj | 网络 |

### i/ — 6 个
| 库名 | 分类 |
|------|------|
| ijkplayer4cj | 音视频 |
| image-filters-cj | 图像处理 |
| ini | 数据解析 |
| io4cj | 基础设施 |
| is-png-cj | 工具类 |
| is-webp-cj | 工具类 |

### j/ — 1 个
| 库名 | 分类 |
|------|------|
| jwt4cj | 数据解析 |

### k/ — 1 个
| 库名 | 分类 |
|------|------|
| kv4cj | 数据存储 |

### l/ — 6 个
| 库名 | 分类 |
|------|------|
| large-image-cj | 图像处理 |
| leven4cj | 算法类 |
| list-view-cj | UI类 |
| log-cj | 日志类 |
| lottie4cj | 动画类 |
| lyric-view-cj | UI类 |

### m/ — 11 个
| 库名 | 分类 |
|------|------|
| markdown4cj | 开发者类 |
| **markwon4cj** | 开发者类 ✅ |
| matrix4cj | 科学计算 |
| md2_cj | 安全类 |
| md5-cj | 安全类 |
| memorycache | 数据存储 |
| metaphone4cj | 算法类 |
| mime4cj | 基础设施 |
| mp3tag4cj | 音视频 |
| mp4parser4cj | 音视频 |
| mqtt4cj | 数据封装传递 |

### n/ — 3 个
| 库名 | 分类 |
|------|------|
| native-module-cj | 基础设施 ✅ |
| net4cj | 网络 |
| newbie-guide-cj | UI类 |
| ntp4cj | 网络 |

### o/ — 1 个
| 库名 | 分类 |
|------|------|
| oauth4cj | 安全类 |

### p/ — 9 个
| 库名 | 分类 |
|------|------|
| pbkdf2 | 安全类 |
| phonenumber4cj | 工具类 |
| photoview4cj | 图像处理 |
| pinyin4cj | 工具类 |
| pkcs | 安全类 |
| prism4cj | 开发者类 |
| progress-bar-cj | UI类 |
| protobuf-cj | 数据解析 |
| protobuf-format-cj | 数据解析 |

### q/ — 2 个
| 库名 | 分类 |
|------|------|
| qrcode4cj | 图像处理 |
| quartz4cj | 任务调度 |

### r/ — 5 个
| 库名 | 分类 |
|------|------|
| rebound4cj | 动画类 |
| RecyclerViewAnimators4cj | UI类 |
| refresh-layout-cj | UI类 |
| rounded-image-view-cj | 图像处理 |
| rpc4cj | 网络 |

### s/ — 9 个
| 库名 | 分类 |
|------|------|
| scientific | 科学计算 |
| sha1-cj | 安全类 |
| sha256-cj | 安全类 |
| shimmer4cj | 动画类 |
| soundex-code-cj | 算法类 |
| string-utils-cj | 工具类 ✅ |
| svg4cj | 图像处理 |
| svga-cj | 动画类 |
| swipe-item-cj | UI类 |
| swipe-layout-cj | UI类 |

### t/ — 3 个
| 库名 | 分类 |
|------|------|
| tar4cj | 工具类 |
| text-layout-cj | UI类 |
| toml4cj | 数据解析 |

### u/ — 2 个
| 库名 | 分类 |
|------|------|
| upload4cj | 网络 |
| uuid4cj | 工具类 |

### v/ — 3 个
| 库名 | 分类 |
|------|------|
| vcard4cj | 工具类 |
| video-compress-cj | 工具类 |
| videocache4cj | 音视频 |

### w/ — 1 个
| 库名 | 分类 |
|------|------|
| wheel-picker-cj | UI类 |

### x/ — 3 个
| 库名 | 分类 |
|------|------|
| xml-ffi | 数据解析 |
| xml_stream | 数据解析 |
| xmpp4cj | 网络 |

### y/ — 1 个
| 库名 | 分类 |
|------|------|
| yaml4cj | 数据解析 |

### z/ — 2 个
| 库名 | 分类 |
|------|------|
| zip4cj | 工具类 |
| zlib4cj | 工具类 |

### standard/ — 标准库已覆盖
标准库在 TPC-Compare.md 中出现 8 次 (序号 1/3/41/43/48/61/65/121)，表示仓颉标准库自身已支持对应功能，无需单独移植。

---

## 6. 与 build_in_harmonyos 的对应关系

| build_in_harmonyos | build_in_cangjie | 说明 |
|---|---|---|
| `archives/{letter}/{name}/` | `archives/{letter}/{tpc_name}/` | 同样按首字母分组 |
| 394 个已存档项目 | 113 个 TPC 库 (3 个已就绪) | 从 0 到 1 的过程 |
| OpenHarmony 命名 (nsync/bash) | TPC 命名 (xxx4cj/xxx-ffi/xxx-cj) | 遵循仓颉官方规范 |

---

> 本规范文件位于 `archives/TPC_DIRECTORY_SPEC.md`，是 build_in_cangjie 项目 archives 目录的唯一权威结构规范。
