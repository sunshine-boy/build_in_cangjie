// FixedPointPreCompInfo.cj — 自动翻译
// 源: org.bouncycastle.math.ec.FixedPointPreCompInfo
// 模块: bouncycastle::math::ec

class FixedPointPreCompInfo {

    public func getLookupTable(): ECLookupTable {
    return lookupTable
    }

    public func setLookupTable(lookupTable: ECLookupTable) {
    this.lookupTable = lookupTable
    }

    public func getOffset(): ECPoint {
    return offset
    }

    public func setOffset(offset: ECPoint) {
    this.offset = offset
    }

    public func getWidth(): Int64 {
    return width
    }

    public func setWidth(width: Int64) {
    this.width = width
    }

}