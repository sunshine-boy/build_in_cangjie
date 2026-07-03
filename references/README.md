# 参考资料 (references/)

本目录存放仓颉编译框架的**外部参考资料**，作为知识图谱（`knowledge/`）的补充。

## 用途

- `corpus_rag.py` 同步的 CangjieCorpus（30 个 std 模块全文）的可缓存副本
- 仓颉官方文档/规范的关键摘录（用于离线 RAG 检索）
- 上游语言（Java/Kotlin → Cangjie）API 映射参考表

## 与 knowledge/ 的区别

| 目录 | 内容 | 性质 |
|------|------|------|
| `knowledge/` | 项目自建的错误图谱（273 条 KV+MD） | 自有、可编辑、可发布 |
| `references/` | 外部官方资料的缓存/摘录 | 引用、只读、可重新同步 |

## 同步命令

```bash
# 同步 CangjieCorpus 到本地（用于 RAG 兜底）
cjc-run.py corpus sync

# 查看 corpus 状态
cjc-run.py corpus status
```

> 默认 corpus 数据缓存在此目录下。如需清理，删除本目录内容后重新 `corpus sync`。
