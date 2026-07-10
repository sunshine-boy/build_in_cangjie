// SQIsignHashLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignHashLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class SQIsignHashLvl3 {

    static public func hashToChallenge(pkCurve: EcCurve, comCurve: EcCurve, message: Array<Int8>): BigInt {
    return SQIsignHash.hashToChallenge(GfFieldLvl3.INSTANCE, pkCurve, comCurve, message,            PrecompLvl3.SECURITY_BITS, PrecompLvl3.HASH_ITERATIONS,            PrecompLvl3.TORSION_EVEN_POWER, PrecompLvl3.SQIsign_RESPONSE_LENGTH)
    }

}