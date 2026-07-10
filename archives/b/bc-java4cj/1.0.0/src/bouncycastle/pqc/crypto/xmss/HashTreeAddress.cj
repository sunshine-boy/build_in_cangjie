// HashTreeAddress.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.HashTreeAddress
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Pack

class HashTreeAddress {

    public func withTreeHeight(val: Int64): Builder {
    treeHeight = val
    return this
    }

    public func withTreeIndex(val: Int64): Builder {
    treeIndex = val
    return this
    }

    public func build(): XMSSAddress {
    return HashTreeAddress(this)
    }

    public func getThis(): Builder {
    return this
    }

    public func toByteArray(): Array<Int8> {
    let byteRepresentation: Array<Int8> = super.toByteArray()
    Pack.intToBigEndian(padding, byteRepresentation,16)
    Pack.intToBigEndian(treeHeight, byteRepresentation, 20)
    Pack.intToBigEndian(treeIndex, byteRepresentation, 24)
    return byteRepresentation
    }

    public func getPadding(): Int64 {
    return padding
    }

    public func getTreeHeight(): Int64 {
    return treeHeight
    }

    public func getTreeIndex(): Int64 {
    return treeIndex
    }

}