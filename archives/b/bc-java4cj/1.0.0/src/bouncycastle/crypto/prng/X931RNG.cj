// X931RNG.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.X931RNG
// 模块: bouncycastle::crypto::prng

use bouncycastle::crypto::BlockCipher

class X931RNG {

    public func process(res: Array<Int8>, a: Array<Int8>, b: Array<Int8>) {
    var i = 0
    while (i != res.size) {
        res[i] = (byte)(a[i] ^ b[i])
        i++
    }
    engine.processBlock(res, 0, res, 0)
    }

    public func increment(val: Array<Int8>) {
    var i = val.size - 1
    while (i >= 0) {
        if (++val[i] != 0) {
            break
        }
        i--
    }
    }

    static public func isTooLarge(bytes: Array<Int8>, maxBytes: Int64): Bool {
    return bytes != null && bytes.size > maxBytes
    }

}