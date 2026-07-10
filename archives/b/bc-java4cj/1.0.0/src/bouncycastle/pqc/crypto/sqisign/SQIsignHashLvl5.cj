// SQIsignHashLvl5.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignHashLvl5
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class SQIsignHashLvl5 {

    static public func hashToChallenge(pkCurve: EcCurve, comCurve: EcCurve, message: Array<Int8>): BigInt {
    return SQIsignHash.hashToChallenge(GfFieldLvl5.INSTANCE, pkCurve, comCurve, message,            PrecompLvl5.SECURITY_BITS, PrecompLvl5.HASH_ITERATIONS,            PrecompLvl5.TORSION_EVEN_POWER, PrecompLvl5.SQIsign_RESPONSE_LENGTH)
    }

}