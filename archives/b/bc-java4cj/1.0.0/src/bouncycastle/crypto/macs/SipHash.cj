// SipHash.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.SipHash
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class SipHash {

    public func getAlgorithmName(): String {
    return "SipHash-" + c + "-" + d
    }

    public func getMacSize(): Int64 {
    return 8
    }

    public func init(params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("'params' must be an instance of KeyParameter") {
    }
    let keyParameter: KeyParameter = (params as KeyParameter)
    let key: Array<Int8> = keyParameter.getKey()
    if (key.size != 16)        {
            throw new IllegalArgumentException("'params' must be a 128-bit key") {
    }
    this.k0 = Pack.littleEndianToLong(key, 0)
    this.k1 = Pack.littleEndianToLong(key, 8)
    reset()
    }

    public func update(input: Int8) {
    m >>>= 8
    m |= (input & 0xffL) << 56
    if (++wordPos == 8)        {
            processMessageWord() {
        ;
            wordPos = 0
    }
    }

    public func doFinal(): Int64 {
    // NOTE: 2 distinct shifts to avoid "64-bit shift" when wordPos == 0
    Pos == 0        m >>>= ((7 - wordPos) << 3)
    m >>>= 8
    m |= (((wordCount << 3) + wordPos) & 0xffL) << 56
    processMessageWord()
    v2 ^= 0xffL
    applySipRounds(d)
    let result: Int64 = v0 ^ v1 ^ v2 ^ v3
    reset()
    return result
    }

    public func reset() {
    v0 = k0 ^ 0x736f6d6570736575L
    v1 = k1 ^ 0x646f72616e646f6dL
    v2 = k0 ^ 0x6c7967656e657261L
    v3 = k1 ^ 0x7465646279746573L
    m = 0
    wordPos = 0
    wordCount = 0
    }

    public func processMessageWord() {
    ++wordCount
    v3 ^= m
    applySipRounds(c)
    v0 ^= m
    }

    public func applySipRounds(n: Int64) {
    let r0: Int64 = v0, r1 = v1, r2 = v2, r3 = v3
    for (r in 0..n) {
        r0 += r1
        r2 += r3
        r1 = rotateLeft(r1, 13)
        r3 = rotateLeft(r3, 16)
        r1 ^= r0
        r3 ^= r2
        r0 = rotateLeft(r0, 32)
        r2 += r1
        r0 += r3
        r1 = rotateLeft(r1, 17)
        r3 = rotateLeft(r3, 21)
        r1 ^= r2
        r3 ^= r0
        r2 = rotateLeft(r2, 32)
    }
    v0 = r0
    v1 = r1
    v2 = r2
    v3 = r3
    }

    static public func rotateLeft(x: Int64, n: Int64): Int64 {
    return (x << n) | (x >>> -n)
    }

}