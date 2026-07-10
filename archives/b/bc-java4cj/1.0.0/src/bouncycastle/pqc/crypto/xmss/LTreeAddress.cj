// LTreeAddress.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.LTreeAddress
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Pack

class LTreeAddress {

    public func withLTreeAddress(val: Int64): Builder {
    lTreeAddress = val
    return this
    }

    public func withTreeHeight(val: Int64): Builder {
    treeHeight = val
    return this
    }

    public func withTreeIndex(val: Int64): Builder {
    treeIndex = val
    return this
    }

    public func build(): XMSSAddress {
    return LTreeAddress(this)
    }

    public func getThis(): Builder {
    return this
    }

    public func toByteArray(): Array<Int8> {
    let byteRepresentation: Array<Int8> = super.toByteArray()
    Pack.intToBigEndian(lTreeAddress, byteRepresentation, 16)
    Pack.intToBigEndian(treeHeight, byteRepresentation, 20)
    Pack.intToBigEndian(treeIndex, byteRepresentation, 24)
    return byteRepresentation
    }

    public func getLTreeAddress(): Int64 {
    return lTreeAddress
    }

    public func getTreeHeight(): Int64 {
    return treeHeight
    }

    public func getTreeIndex(): Int64 {
    return treeIndex
    }

}