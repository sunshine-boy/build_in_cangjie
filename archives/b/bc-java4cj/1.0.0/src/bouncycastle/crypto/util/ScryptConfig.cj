// ScryptConfig.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.ScryptConfig
// 模块: bouncycastle::crypto::util

use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers

class for {

    public func withSaltLength(saltLength: Int64): Builder {
    this.saltLength = saltLength
    return this
    }

    public func build(): ScryptConfig {
    return ScryptConfig(this)
    }

    static public func isPowerOf2(x: Int64): Bool {
    return ((x & (x - 1)) == 0)
    }

    public func getCostParameter(): Int64 {
    return costParameter
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func getParallelizationParameter(): Int64 {
    return parallelizationParameter
    }

    public func getSaltLength(): Int64 {
    return saltLength
    }

}