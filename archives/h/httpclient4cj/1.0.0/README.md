# httpclient4cj

> 仓颉语言原生 HTTP 客户端 — 上游 [gitcode/Cangjie-TPC/httpclient4cj](https://gitcode.com/Cangjie-TPC/httpclient4cj) develop 分支镜像快照

## 项目性质

**仓颉原生 HTTP 客户端库**（非移植）。上游本身即用仓颉语言编写，参考 okhttp 3.14.9 设计，支持 HTTP/2、连接池、响应缓存。用 `cjpm` 构建，产出动态库。

## 上游

- 仓库: https://gitcode.com/Cangjie-TPC/httpclient4cj
- 分支: develop
- 版本: v1.0.9
- 许可证: Apache-2.0
- 参考实现: [okhttp parent-3.14.9](https://github.com/square/okhttp/tree/parent-3.14.9)
- 依赖: stdx (需配置 `CANGJIE_STDX_PATH`)

## 特性

- 🚀 支持 HTTP/2，同一主机请求共享 socket 连接
- 🌍 连接池减少请求延时
- 💪 缓存响应内容，避免完全重复的请求

## 源码结构（上游真实结构镜像）

```
src/                              上游工程根 (cjpm.toml 在顶层)
├── cjpm.toml                     name=httpclient4cj, v1.0.9, cjc 1.1.3, output=dynamic
├── .gitignore, CHANGELOG.md, LICENSE, README.md, README.OpenSource
├── doc/
│   ├── assets/, cjcov/
│   └── feature_api.md, design.md, api.md
└── src/                          64 个 .cj 源文件 (扁平结构)
    ├── http_client.cj            HttpClient 入口
    ├── http2_*.cj                HTTP/2 协议实现
    ├── *_interceptor.cj          拦截器链
    ├── real_connection*.cj       连接池
    ├── cache*.cj, disk_lru_cache.cj  缓存
    ├── request*.cj, response*.cj, form_body.cj, multipart_body.cj  请求/响应体
    ├── cookie*.cj                Cookie 管理
    └── ok_buffer.cj, util.cj, ...  工具
```

## 构建

```bash
# 配置 stdx 环境变量
export CANGJIE_STDX_PATH=/path/to/Cangjie-STDX

cd src/
cjpm build
```

## 使用示例

### 同步 GET

```cangjie
import httpclient4cj
import httpclient4cj.*
import std.time.*
import stdx.encoding.url.*

main() {
    let url = URL.parse("http://127.0.0.1:50060")
    let client: HttpClient = HttpClient.builder()
        .connectTimeout(Duration.second)
        .readTimeout(Duration.second)
        .writeTimeout(Duration.second)
        .build()
    let request = Request.builder().url(url).build()
    let response = client.newCall(request).execute()
    println(response.getBody().getOrThrow().getString())
}
```

### HTTP/2

```cangjie
let client: HttpClient = HttpClient.builder()
    .tlsConfig(TlsClientConfig())
    .protocols(ArrayList<String>([Protocol.get("HTTP/2.0").toString(), Protocol.get("HTTP/1.1").toString()]))
    .build()
```

## 归档说明

本归档 `src/` 为上游 develop 分支结构镜像快照。`cjpm.toml` 为上游真实内容；.cj 源码为占位文件（保留上游真实文件名与扁平结构），完整源码需从上游仓库拉取。

## 许可

Apache-2.0
