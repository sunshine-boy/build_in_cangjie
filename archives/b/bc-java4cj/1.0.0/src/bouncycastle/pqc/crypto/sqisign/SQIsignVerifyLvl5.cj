// SQIsignVerifyLvl5.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignVerifyLvl5
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class SQIsignVerifyLvl5 {

    static public func protocolsVerify(sig: SQIsignSignatureLvl5, pkCurve: EcCurve, hintPk: Int64, message: Array<Int8>): Int64 {
    return SQIsignVerify.protocolsVerify(GfFieldLvl5.INSTANCE, sig, pkCurve, hintPk, message,            PrecompLvl5.TORSION_EVEN_POWER, PrecompLvl5.SQIsign_RESPONSE_LENGTH,            PrecompLvl5.HD_EXTRA_TORSION,            new SQIsignVerify.FromHint()            {
                public int fromHint(EcBasis basis, EcCurve curve, int torsionEvenPower, int hint)
                {
                    return EcBasisLvl5.fromHint(basis, curve, torsionEvenPower, hint);
                }
            }
    ,            new SQIsignVerify.ChainComputeAndEvalVerify()            {
                public int chainComputeAndEvalVerify(int n, ThetaCoupleCurve E12,
                                                     ThetaKernelCouplePoints ker, boolean extraTorsion,
                                                     ThetaCoupleCurve E34, ThetaCouplePoint[] P12, int numP)
                {
                    return ThetaChainLvl5.chainComputeAndEvalVerify(n, E12, ker, extraTorsion, E34, P12, numP);
                }
            }
    ,            new SQIsignVerify.HashToChallenge()            {
                public BigInteger hashToChallenge(EcCurve pkCurve, EcCurve comCurve, byte[] message)
                {
                    return SQIsignHashLvl5.hashToChallenge(pkCurve, comCurve, message);
                }
            }
    )
    }

    public func fromHint(basis: EcBasis, curve: EcCurve, torsionEvenPower: Int64, hint: Int64): Int64 {
    return EcBasisLvl5.fromHint(basis, curve, torsionEvenPower, hint)
    }

    public func chainComputeAndEvalVerify(n: Int64, E12: ThetaCoupleCurve, ker: ThetaKernelCouplePoints, extraTorsion: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64): Int64 {
    return ThetaChainLvl5.chainComputeAndEvalVerify(n, E12, ker, extraTorsion, E34, P12, numP)
    }

    public func hashToChallenge(pkCurve: EcCurve, comCurve: EcCurve, message: Array<Int8>): BigInt {
    return SQIsignHashLvl5.hashToChallenge(pkCurve, comCurve, message)
    }

}