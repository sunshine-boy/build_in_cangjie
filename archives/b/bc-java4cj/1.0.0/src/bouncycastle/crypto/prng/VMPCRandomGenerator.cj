// VMPCRandomGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.VMPCRandomGenerator
// 模块: bouncycastle::crypto::prng

use bouncycastle::util::Pack

class VMPCRandomGenerator {

    public func addSeedMaterial(seed: Array<Int8>) {
    for (m in 0..seed.size) {
        s = P[(s + P[n & 0xff] + seed[m]) & 0xff]
        let temp: Int8 = P[n & 0xff]
        P[n & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
        n = (byte) ((n + 1) & 0xff)
    }
    }

    public func nextBytes(bytes: Array<Int8>) {
    nextBytes(bytes, 0, bytes.size)
    }

}