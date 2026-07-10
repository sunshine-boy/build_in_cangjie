// SQIsignHash.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignHash
// 模块: bouncycastle::pqc::crypto::sqisign

use bouncycastle::crypto::digests::SHAKEDigest
use std::math

class SQIsignHash {

    static public func leBytesToBigInteger(le: Array<Int8>): BigInt {
    let be: Array<Int8> = Array<Int8>(le.size + 1)
    be[0] = 0
    for (i in 0..le.size) {
        be[1 + i] = le[le.size - 1 - i]
    }
    return BigInt(be)
    }

}