// XMSSAddress.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSAddress
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Pack

class XMSSAddress {

    public func withLayerAddress(val: Int64): T {
    layerAddress = val
    return getThis()
    }

    public func withTreeAddress(val: Int64): T {
    treeAddress = val
    return getThis()
    }

    public func withKeyAndMask(val: Int64): T {
    keyAndMask = val
    return getThis()
    }

    public func toByteArray(): Array<Int8> {
    let byteRepresentation: Array<Int8> = Array<Int8>(32)
    Pack.intToBigEndian(layerAddress, byteRepresentation, 0)
    Pack.longToBigEndian(treeAddress, byteRepresentation, 4)
    Pack.intToBigEndian(type, byteRepresentation, 12)
    Pack.intToBigEndian(keyAndMask, byteRepresentation, 28)
    return byteRepresentation
    }

    public func getLayerAddress(): Int64 {
    return layerAddress
    }

    public func getTreeAddress(): Int64 {
    return treeAddress
    }

    public func getType(): Int64 {
    return type
    }

    public func getKeyAndMask(): Int64 {
    return keyAndMask
    }

}