// ScalarSplitParameters.cj — 自动翻译
// 源: org.bouncycastle.math.ec.endo.ScalarSplitParameters
// 模块: bouncycastle::math::ec::endo

use std::math

class ScalarSplitParameters {

    static public func checkVector(v: Array<BigInt>, name: String) {
    if (v == null || v.size != 2 || v[0] == null || v[1] == null)        {
            throw new IllegalArgumentException("'" + name + "' must consist of exactly 2 (non-null) values") {
    }
    }

    public func getV1A(): BigInt {
    return v1A
    }

    public func getV1B(): BigInt {
    return v1B
    }

    public func getV2A(): BigInt {
    return v2A
    }

    public func getV2B(): BigInt {
    return v2B
    }

    public func getG1(): BigInt {
    return g1
    }

    public func getG2(): BigInt {
    return g2
    }

    public func getBits(): Int64 {
    return bits
    }

}