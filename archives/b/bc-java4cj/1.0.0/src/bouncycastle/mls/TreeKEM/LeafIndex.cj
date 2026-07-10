// LeafIndex.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.LeafIndex
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::mls::TreeSize
use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use std::collection
use std::io

class LeafIndex {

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
    let leafIndex: LeafIndex = (o as LeafIndex)
    return value == leafIndex.value
    }

    public func hashCode(): Int64 {
    return Objects.hash(value)
    }

    public func commonAncestor(other: LeafIndex): NodeIndex {
    if (this == other)        {
            return new NodeIndex(this) {
    }
    let k: Int64 = 0
    let xv: Int64 = (new NodeIndex(this)).value()
    let yv: Int64 = (new NodeIndex(other)).value()
    while (xv != yv) {
        xv >>= 1
        yv >>= 1
        k += 1
    }
    let prefix: Int64 = xv << k
    let stop: Int64 = (1L << (k - 1))
    return NodeIndex(prefix + stop - 1)
    }

    public func directPath(size: TreeSize): NodeIndex {
    let d: NodeIndex = new Vector<NodeIndex>()
    let n: NodeIndex = NodeIndex(this)
    let r: NodeIndex = NodeIndex.root(size)
    if (n == r) {
        return d
    }
    let p: NodeIndex = n.parent()
    while (!p == r)        {
            d.append(p);
            p = p.parent() {
    }
    // Include the root unless this is a one-member tree
    mber tree        if (!n == r)        {
            d.append(p);
        }
    return d
    }

    public func writeTo(stream: MLSOutputStream) {
    stream.write(value)
    }

}