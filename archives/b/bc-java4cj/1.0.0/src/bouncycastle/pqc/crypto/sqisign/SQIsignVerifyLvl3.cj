// SQIsignVerifyLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignVerifyLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class SQIsignVerifyLvl3 {

    static public func protocolsVerify(sig: SQIsignSignatureLvl3, pkCurve: EcCurve, hintPk: Int64, message: Array<Int8>): Int64 {
    return SQIsignVerify.protocolsVerify(GfFieldLvl3.INSTANCE, sig, pkCurve, hintPk, message,            PrecompLvl3.TORSION_EVEN_POWER, PrecompLvl3.SQIsign_RESPONSE_LENGTH,            PrecompLvl3.HD_EXTRA_TORSION,            new SQIsignVerify.FromHint()            {
                public int fromHint(EcBasis basis, EcCurve curve, int torsionEvenPower, int hint)
                {
                    return EcBasisLvl3.fromHint(basis, curve, torsionEvenPower, hint);
                }
            }
    ,            new SQIsignVerify.ChainComputeAndEvalVerify()            {
                public int chainComputeAndEvalVerify(int n, ThetaCoupleCurve E12,
                                                     ThetaKernelCouplePoints ker, boolean extraTorsion,
                                                     ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP)
                {
                    return ThetaChainLvl3.chainComputeAndEvalVerify(n, E12, ker, extraTorsion, E34, P12, numP);
                }
            }
    ,            new SQIsignVerify.HashToChallenge()            {
                public BigInteger hashToChallenge(EcCurve pkCurve, EcCurve comCurve, byte[] message)
                {
                    return SQIsignHashLvl3.hashToChallenge(pkCurve, comCurve, message);
                }
            }
    )
    }

    public func fromHint(basis: EcBasis, curve: EcCurve, torsionEvenPower: Int64, hint: Int64): Int64 {
    return EcBasisLvl3.fromHint(basis, curve, torsionEvenPower, hint)
    }

    public func chainComputeAndEvalVerify(n: Int64, E12: ThetaCoupleCurve, ker: ThetaKernelCouplePoints, extraTorsion: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64): Int64 {
    return ThetaChainLvl3.chainComputeAndEvalVerify(n, E12, ker, extraTorsion, E34, P12, numP)
    }

    public func hashToChallenge(pkCurve: EcCurve, comCurve: EcCurve, message: Array<Int8>): BigInt {
    return SQIsignHashLvl3.hashToChallenge(pkCurve, comCurve, message)
    }

}