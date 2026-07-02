/**
 * markwon4cj-parser/parser/node.cj
 * AST 节点类型定义
 *
 * 对应 Markwon v4.6.2:
 *   - org.commonmark.node.Node (抽象基类)
 *   - org.commonmark.node.AbstractVisitor (访问者)
 */

package markwon4cj_parser.parser

/**
 * Markdown AST 节点类型枚举
 * 对应 commonmark-java / Markwon 核心节点类型
 */
public enum NodeType {
    // === 块级节点 ===
    DOCUMENT,          // 文档根节点
    HEADING,           // 标题 (# ## ### …)
    PARAGRAPH,         // 段落
    BLOCK_QUOTE,       // 引用块 (>)
    LIST,              // 列表 (有序/无序)
    LIST_ITEM,         // 列表项
    CODE_BLOCK,        // 代码块 (``` 或缩进)
    FENCED_CODE_BLOCK, // 围栏代码块
    HTML_BLOCK,        // HTML 块
    THEMATIC_BREAK,    // 分隔线 (---)
    TABLE,             // 表格 (Markdown 扩展)

    // === 行内节点 ===
    TEXT,              // 纯文本
    CODE,              // 行内代码 (`)
    EMPHASIS,          // 斜体 (*text*)
    STRONG_EMPHASIS,   // 粗体 (**text**)
    LINK,              // 链接 [text](url)
    IMAGE,             // 图片 ![alt](src)
    HTML_INLINE,       // 行内 HTML
    SOFT_LINE_BREAK,   // 软换行
    HARD_LINE_BREAK,   // 硬换行 (两个空格 + 换行)
    STRIKETHROUGH,     // 删除线 (~~text~~, 扩展)

    // === 表格子节点 ===
    TABLE_HEAD,        // 表头行
    TABLE_BODY,        // 表体
    TABLE_ROW,         // 表行
    TABLE_CELL,        // 表单元格
}

/**
 * Markdown AST 节点
 *
 * 对应 Markwon 的 CoreBlock / Inline / Node 继承体系，
 * 采用组合模式：每个节点持有子节点链表和下一个兄弟节点指针。
 */
public class Node {
    /// 节点类型
    public var nodeType: NodeType

    /// 字面量内容（文本、代码、链接文本等）
    public var literal: String = ""

    /// 父节点
    public var parent: Node? = nil

    /// 第一个子节点
    public var firstChild: Node? = nil

    /// 最后一个子节点
    public var lastChild: Node? = nil

    /// 下一个兄弟节点
    public var next: Node? = nil

    /// 上一个兄弟节点
    public var prev: Node? = nil

    /// 源位置：行号
    public var sourceLine: Int64 = 0

    /// 源位置：列号
    public var sourceCol: Int64 = 0

    // === 扩展属性（按节点类型使用）===

    /// 标题级别 (HEADING 节点用)
    public var headingLevel: Int64 = 0

    /// 列表是否有序 (LIST 节点用)
    public var listOrdered: Bool = false

    /// 列表起始序号 (LIST 节点用)
    public var listStartNumber: Int64 = 1

    /// 链接/图片 URL (LINK / IMAGE 节点用)
    public var url: String = ""

    /// 链接/图片标题 (LINK / IMAGE 节点用)
    public var title: String = ""

    /// 围栏代码块语言标识 (FENCED_CODE_BLOCK 节点用)
    public var fenceInfo: String = ""

    /// 表格对齐方式 (TABLE_CELL 节点用, -1=左, 0=居中, 1=右)
    public var cellAlignment: Int64 = -1

    /**
     * 构造节点
     *
     * @param nodeType 节点类型
     */
    public init(nodeType: NodeType) {
        this.nodeType = nodeType
    }

    /**
     * 追加子节点到末尾
     *
     * @param child 待追加的子节点
     */
    public func appendChild(child: Node) {
        child.parent = this
        child.next = nil
        child.prev = this.lastChild

        if this.lastChild != nil {
            this.lastChild!.next = child
        } else {
            this.firstChild = child
        }
        this.lastChild = child
    }

    /**
     * 在当前节点之后插入兄弟节点
     *
     * @param sibling 待插入的兄弟节点
     */
    public func insertAfter(sibling: Node) {
        sibling.parent = this.parent
        sibling.prev = this
        sibling.next = this.next

        if this.next != nil {
            this.next!.prev = sibling
        }
        this.next = sibling

        if this.parent != nil && this.parent!.lastChild == this {
            this.parent!.lastChild = sibling
        }
    }

    /**
     * 从父节点中移除自身
     */
    public func unlink() {
        if this.prev != nil {
            this.prev!.next = this.next
        }
        if this.next != nil {
            this.next!.prev = this.prev
        }
        if this.parent != nil {
            if this.parent!.firstChild == this {
                this.parent!.firstChild = this.next
            }
            if this.parent!.lastChild == this {
                this.parent!.lastChild = this.prev
            }
        }
        this.parent = nil
        this.prev = nil
        this.next = nil
    }

    /**
     * 是否有子节点
     */
    public func hasChildren(): Bool {
        return this.firstChild != nil
    }

    /**
     * 是否叶节点（无子节点）
     */
    public func isLeaf(): Bool {
        return this.firstChild == nil
    }

    /**
     * 获取所有子节点（列表拷贝）
     */
    public func getChildren(): ArrayList<Node> {
        let list = ArrayList<Node>()
        var cur = this.firstChild
        while cur != nil {
            list.append(cur!)
            cur = cur!.next
        }
        return list
    }

    /**
     * 以缩进格式输出 AST 树
     */
    public func dumpTree(indent: String = ""): String {
        let sb = StringBuilder()
        sb.append("${indent}${this.nodeType}")
        if this.literal != "" {
            let lit = this.literal.take(40).replace("\n", "\\n")
            sb.append(" \"${lit}\"")
        }
        if this.nodeType == NodeType.HEADING {
            sb.append(" (h${this.headingLevel})")
        }
        if this.nodeType == NodeType.LINK {
            sb.append(" url=\"${this.url}\"")
        }
        sb.append("\n")

        var child = this.firstChild
        while child != nil {
            sb.append(child!.dumpTree(indent + "  "))
            child = child!.next
        }
        return sb.toString()
    }

    /**
     * 收集所有指定类型的节点
     */
    public func findNodes(targetType: NodeType): ArrayList<Node> {
        let result = ArrayList<Node>()
        if this.nodeType == targetType {
            result.append(this)
        }
        var child = this.firstChild
        while child != nil {
            let sub = child!.findNodes(targetType)
            for n in sub {
                result.append(n)
            }
            child = child!.next
        }
        return result
    }
}
