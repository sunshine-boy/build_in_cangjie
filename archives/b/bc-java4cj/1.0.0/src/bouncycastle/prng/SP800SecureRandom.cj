// SP800SecureRandom.cj — 自动翻译
// 源: org.bouncycastle.prng.SP800SecureRandom
// 模块: bouncycastle::prng

use std::security

class SP800SecureRandom {

    public func nextBytes(bytes: Array<Int8>) {
    for (i in 0..bytes.size) {
        bytes[i] = (byte)(seed[i % seed.size] ^ time())
    }
    }

    public func generateSeed(numBytes: Int64): Array<Int8> {
    let r: Array<Int8> = Array<Int8>(numBytes)
    nextBytes(r)
    return r
    }

}