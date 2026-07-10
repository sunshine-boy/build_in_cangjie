// PGPSessionKey.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSessionKey
// 模块: bouncycastle::openpgp

use bouncycastle::util::encoders::Hex

class PGPSessionKey {

    public func getAlgorithm(): Int64 {
    return algorithm
    }

    public func getKey(): Array<Int8> {
    let copy: Array<Int8> = Array<Int8>(sessionKey.size)
    Array::copyOf(sessionKey,  sessionKey.size)
    return copy
    }

    public func toString(): String {
    return algorithm + ":" + sessionKey
    }

    static public func fromAsciiRepresentation(ascii: String): PGPSessionKey {
    let idx: Int64 = ascii.indexOf(':')
    if (idx < 0)        {
            throw new IllegalArgumentException("Provided ascii encoding does not match expected format <algo-num>:<hex-key>") {
    }
    return new PGPSessionKey(Int64.parse(ascii.slice(0, idx)), Hex.decode(ascii.slice(idx + 1)))
    }

}