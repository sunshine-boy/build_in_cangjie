// SQIsignSignLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignSignLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

use bouncycastle::util::BigIntegers
use std::math
use std::security

class SQIsignSignLvl3 {

    public func arbitraryIsogenyEvaluation(basis: EcBasis, codomain: EcCurve, lideal: QuatLeftIdeal, random: SecureRandom): Int64 {
    return Dim2Id2IsoLvl3.arbitraryIsogenyEvaluation(basis, codomain, lideal, random)
    }

    public func toHint(basis: EcBasis, curve: EcCurve, torsionEvenPower: Int64): Int64 {
    return EcBasisLvl3.toHint(basis, curve, torsionEvenPower)
    }

    public func chainComputeAndEvalRandomized(n: Int64, E12: ThetaCoupleCurve, ker: ThetaKernelCouplePoints, extraTorsion: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64, random: SecureRandom): Int64 {
    return ThetaChainLvl3.chainComputeAndEvalRandomized(n, E12, ker, extraTorsion, E34, P12, numP, random)
    }

    public func hashToChallenge(pkCurve: EcCurve, comCurve: EcCurve, message: Array<Int8>): BigInt {
    return SQIsignHashLvl3.hashToChallenge(pkCurve, comCurve, message)
    }

    static public func protocolsSign(sig: SQIsignSignatureLvl3, pkCurve: EcCurve, sk: SQIsignSecretKeyData, message: Array<Int8>, random: SecureRandom): Int64 {
    return SQIsignSign.protocolsSign(PARAMS, sig, pkCurve, sk, message, random)
    }

}