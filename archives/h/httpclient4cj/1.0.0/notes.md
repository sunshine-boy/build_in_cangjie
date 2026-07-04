# httpclient4cj v1.0.9 归档笔记

## 元信息
- 上游: gitcode/Cangjie-TPC/httpclient4cj develop 分支
- 版本: v1.0.9
- 类型: 仓颉原生库镜像 (非移植)
- 参考实现: okhttp parent-3.14.9
- 许可证: Apache-2.0
- 归档时间: 2026-07-05

## 归档依据
- 上游本身即仓颉语言编写，用 cjpm 构建，非鸿蒙 hvigor 工程
- 顶层 cjpm.toml (name=httpclient4cj, version=1.0.9, cjc-version=1.1.3, output-type=dynamic)
- 源码 src/ 扁平结构, 64 个 .cj 文件, 无子目录划分
- 依赖 stdx (CANGJIE_STDX_PATH), 4 个目标平台 (aarch64/x86_64-linux-ohos, x86_64-linux-gnu, x86_64-w64-mingw32)

## 模块划分 (用于 G5 完备性统计, 上游为扁平结构, 此处按功能逻辑分组)
- httpclient4cj-core: HttpClient/Request/Response/Call/Dispatcher (11 文件)
- httpclient4cj-http2: HTTP/2 协议 + HPACK (11 文件)
- httpclient4cj-interceptor: 拦截器链 (6 文件)
- httpclient4cj-connection: 连接池/路由/DNS (12 文件)
- httpclient4cj-cache: DiskLruCache/CacheControl (4 文件)
- httpclient4cj-body: Form/Multipart/RequestBody (3 文件)
- httpclient4cj-cookie: Cookie 管理 (2 文件)
- httpclient4cj-utils: Buffer/Source/Sink/Headers/工具 (15 文件)
- 合计: 64 文件

## 质量门禁状态
- G0 (干净构建): pending (占位源码, 未实际编译)
- G1 (产物): pending
- G2 (链接): pending
- G3 (多平台): pending
- G4 (元数据): pass (manifest 完整 + README + notes)
- G5 (完备性): pending (占位源码, 未统计 API 数)

## 待办
- [ ] 从上游拉取 64 个 .cj 完整源码替换占位
- [ ] 配置 stdx 环境后执行 cjpm build 验证 G0
- [ ] 补充 doc/api.md 完整内容
- [ ] G5 完备性统计: 对比上游公开 API 数
