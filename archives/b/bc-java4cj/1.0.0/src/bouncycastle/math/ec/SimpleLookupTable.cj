// SimpleLookupTable.cj — 自动翻译
// 源: org.bouncycastle.math.ec.SimpleLookupTable
// 模块: bouncycastle::math::ec

class SimpleLookupTable {

    static public func copy(points: Array<ECPoint>, off: Int64, len: Int64): Array<ECPoint> {
    let result: Array<ECPoint> = Array<ECPoint>(len)
    for (i in 0..len) {
        result[i] = points[off + i]
    }
    return result
    }

    public func getSize(): Int64 {
    return points.size
    }

    public func lookup(index: Int64): ECPoint {
    throw Error("Constant-time lookup not supported")
    }

    public func lookupVar(index: Int64): ECPoint {
    return points[index]
    }

}