// KMIPSplitKey.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.object.KMIPSplitKey
// 模块: bouncycastle::kmip::wire::object

use bouncycastle::kmip::wire::enumeration::KMIPSplitKeyMethod
use std::math

class KMIPSplitKey {

    public func getSplitKeyParts(): Int64 {
    return splitKeyParts
    }

    public func getKeyPartIdentifier(): Int64 {
    return keyPartIdentifier
    }

    public func getSplitKeyThreshold(): Int64 {
    return splitKeyThreshold
    }

    public func getSplitKeyMethod(): KMIPSplitKeyMethod {
    return splitKeyMethod
    }

    public func getPrimeFieldSize(): BigInt {
    return primeFieldSize
    }

    public func getKeyBlock(): KMIPKeyBlock {
    return KMIPKeyBlock
    }

}