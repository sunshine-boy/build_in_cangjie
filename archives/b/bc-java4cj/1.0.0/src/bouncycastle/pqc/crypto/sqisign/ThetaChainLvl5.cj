// ThetaChainLvl5.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ThetaChainLvl5
// 模块: bouncycastle::pqc::crypto::sqisign

class ThetaChainLvl5 {

    static public func chainComputeAndEvalImpl(n: Int64, E12: ThetaCoupleCurve, ker: ThetaKernelCouplePoints, extraTorsion: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64, verify: Bool, randomize: Bool, random: java.security.SecureRandom): Int64 {
    return ThetaChainCompute.chainComputeAndEvalImpl(GfFieldLvl5.INSTANCE,            HdSplittingTransformsLvl5.FP2_CONSTANTS,            HdSplittingTransformsLvl5.EVEN_INDEX,            HdSplittingTransformsLvl5.CHI_EVAL,            HdSplittingTransformsLvl5.SPLITTING_TRANSFORM_INDICES,            HdSplittingTransformsLvl5.NORMALIZATION_TRANSFORM_INDICES,            n, E12, ker, extraTorsion, E34, P12, numP, verify, randomize, random)
    }

    static public func chainComputeAndEval(n: Int64, E12: ThetaCoupleCurve, ker: ThetaKernelCouplePoints, extraTorsion: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64): Int64 {
    return chainComputeAndEvalImpl(n, E12, ker, extraTorsion, E34, P12, numP, false, false, null)
    }

    static public func chainComputeAndEvalVerify(n: Int64, E12: ThetaCoupleCurve, ker: ThetaKernelCouplePoints, extraTorsion: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64): Int64 {
    return chainComputeAndEvalImpl(n, E12, ker, extraTorsion, E34, P12, numP, true, false, null)
    }

    static public func chainComputeAndEvalRandomized(n: Int64, E12: ThetaCoupleCurve, ker: ThetaKernelCouplePoints, extraTorsion: Bool, E34: ThetaCoupleCurve, P12: Array<ThetaCouplePoint>, numP: Int64, random: java.security.SecureRandom): Int64 {
    return chainComputeAndEvalImpl(n, E12, ker, extraTorsion, E34, P12, numP, false, true, random)
    }

}