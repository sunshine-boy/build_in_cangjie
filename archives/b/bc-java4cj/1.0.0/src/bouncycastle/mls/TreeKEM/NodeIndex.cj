// NodeIndex.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.NodeIndex
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::TreeSize
use std::collection

class NodeIndex {

    public func value(): Int64 {
    return value
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let nodeIndex: NodeIndex = (o as NodeIndex)
    return value == nodeIndex.value
    }

    static public func root(size: TreeSize): NodeIndex {
    return new NodeIndex((1L << size.depth()) - 1)
    }

    public func hashCode(): Int64 {
    return Objects.hash(value)
    }

    public func level(): Int64 {
    return Long.numberOfTrailingZeros(~value)
    }

    public func isLeaf(): Bool {
    return value % 2 == 0
    }

    public func isBelow(other: NodeIndex): Bool {
    let lx: Int64 = level()
    let ly: Int64 = other.level()
    return (lx <= ly) && (value >> (ly + 1)) == (other.value >> (ly + 1))
    }

    public func parent(): NodeIndex {
    let k: Int64 = level()
    return new NodeIndex((value | (1L << k)) & ~(1L << (k + 1)))
    }

    public func left(): NodeIndex {
    if (isLeaf()) {
        return this
    }
    let k: Int64 = level()
    return new NodeIndex(value ^ (0x01L << (k - 1)))
    }

    public func right(): NodeIndex {
    if (isLeaf()) {
        return this
    }
    let k: Int64 = level()
    return new NodeIndex(value ^ (0x03L << (k - 1)))
    }

    public func sibling(): NodeIndex {
    //        NodeIndex p = parent();
    //        NodeIndex l = p.left();
    //        if (!this.equals(l)) {
    //            return l;
    //        }
    //
    //        return p.right();
    //
    }

    public func copath(size: TreeSize): NodeIndex {
    let d: NodeIndex = directPath(size)
    if (d.size == 0)        {
            return new ArrayList<NodeIndex>() {
    }
    d.append(0, this)
    d.remove(d.size - 1)
    let cp: NodeIndex = ArrayList()
    for (n in d) {
        cp.append(n.sibling())
    }
    return cp
    }

    public func directPath(size: TreeSize): NodeIndex {
    if (value >= size.width())        {
            throw new Exception("!!!Request for dirpath outside of tree!!!") {
    }
    let d: NodeIndex = new Vector<NodeIndex>()
    let r: NodeIndex = NodeIndex.root(size)
    if (this == r) {
        return d
    }
    let p: NodeIndex = parent()
    while (!p == r)        {
            d.append(p);
            p = p.parent() {
    }
    if (!this == r)        {
            d.add(p) {
    }
    return d
    }

}