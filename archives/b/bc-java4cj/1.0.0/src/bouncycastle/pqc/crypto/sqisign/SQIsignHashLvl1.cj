// SQIsignHashLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignHashLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class SQIsignHashLvl1 {

    static public func hashToChallenge(pkCurve: EcCurve, comCurve: EcCurve, message: Array<Int8>): BigInt {
    return SQIsignHash.hashToChallenge(GfFieldLvl1.INSTANCE, pkCurve, comCurve, message,            PrecompLvl1.SECURITY_BITS, PrecompLvl1.HASH_ITERATIONS,            PrecompLvl1.TORSION_EVEN_POWER, PrecompLvl1.SQIsign_RESPONSE_LENGTH)
    }

}