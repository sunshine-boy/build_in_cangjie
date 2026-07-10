// TreeSize.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeSize
// 模块: bouncycastle::mls

class TreeSize {

    static public func forLeaves(leafCount: Int64): TreeSize {
    assert leafCount >= 0
    let depth: Int64 = Long.SIZE - Long.numberOfLeadingZeros(leafCount - 1)
    return TreeSize(leafCount, depth)
    }

    public func depth(): Int64 {
    return depth
    }

    public func leafCount(): Int64 {
    return leafCount
    }

    public func width(): Int64 {
    return (1L << (depth + 1)) - 1
    }

}