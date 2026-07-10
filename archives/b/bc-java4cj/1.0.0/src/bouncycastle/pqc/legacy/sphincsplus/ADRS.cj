// ADRS.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.ADRS
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class ADRS {

    public func setLayerAddress(layer: Int64) {
    Pack.intToBigEndian(layer, value, OFFSET_LAYER)
    }

    public func getLayerAddress(): Int64 {
    return Pack.bigEndianToInt(value, OFFSET_LAYER)
    }

    public func setTreeAddress(tree: Int64) {
    // tree address is 12 bytes
    12 bytes        Pack.longToBigEndian(tree, value, OFFSET_TREE + 4)
    }

    public func getTreeAddress(): Int64 {
    return Pack.bigEndianToLong(value, OFFSET_TREE + 4)
    }

    public func setTreeHeight(height: Int64) {
    Pack.intToBigEndian(height, value, OFFSET_TREE_HGT)
    }

    public func setTreeIndex(index: Int64) {
    Pack.intToBigEndian(index, value, OFFSET_TREE_INDEX)
    }

    public func getTreeIndex(): Int64 {
    return Pack.bigEndianToInt(value, OFFSET_TREE_INDEX)
    }

    public func setTypeAndClear(type: Int64) {
    Pack.intToBigEndian(type, value, OFFSET_TYPE)
    value.fill(20, value.size, (byte)0)
    }

    public func changeType(type: Int64) {
    Pack.intToBigEndian(type, value, OFFSET_TYPE)
    }

    public func setKeyPairAddress(keyPairAddr: Int64) {
    Pack.intToBigEndian(keyPairAddr, value, OFFSET_KP_ADDR)
    }

    public func getKeyPairAddress(): Int64 {
    return Pack.bigEndianToInt(value, OFFSET_KP_ADDR)
    }

    public func setHashAddress(hashAddr: Int64) {
    Pack.intToBigEndian(hashAddr, value, OFFSET_HASH_ADDR)
    }

    public func setChainAddress(chainAddr: Int64) {
    Pack.intToBigEndian(chainAddr, value, OFFSET_CHAIN_ADDR)
    }

}