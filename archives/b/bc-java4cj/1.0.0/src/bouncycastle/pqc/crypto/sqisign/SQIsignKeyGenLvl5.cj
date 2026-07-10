// SQIsignKeyGenLvl5.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyGenLvl5
// 模块: bouncycastle::pqc::crypto::sqisign

use bouncycastle::util::BigIntegers
use std::security

class SQIsignKeyGenLvl5 {

    static public func protocolsKeygenFull(random: SecureRandom): KeyPair {
    SQIsignKeyGen.Result r = SQIsignKeyGen.protocolsKeygenFull(            PrecompLvl5.IBZ_SEC_DEGREE,            QuatRepresentIntegerParamsLvl5.INSTANCE,            QuatRepresentIntegerParamsLvl5.QUATALG_PINFTY,            PrecompLvl5.QUAT_PRIMALITY_NUM_ITER,            PrecompLvl5.QUAT_EQUIV_BOUND_COEFF,            PrecompLvl5.TORSION_EVEN_POWER,            BigIntegers.longValueExact(PrecompLvl5.P_COFACTOR_FOR_2F),            new SQIsignKeyGen.IdealToIsogeny()            {
                public int arbitraryIsogenyEvaluation(EcBasis canonicalBasis, EcCurve codomain,
                                                      QuatLeftIdeal lideal, SecureRandom rnd)
                {
                    return Dim2Id2IsoLvl5.arbitraryIsogenyEvaluation(canonicalBasis, codomain, lideal, rnd);
                }
            }
    ,            new SQIsignKeyGen.ToHint()            {
                public int toHint(EcBasis basis, EcCurve curve, int torsionEvenPower)
                {
                    return EcBasisLvl5.toHint(basis, curve, torsionEvenPower);
                }
            }
    ,            random)
    return KeyPair(r.sk, r.hintPk)
    }

    public func arbitraryIsogenyEvaluation(canonicalBasis: EcBasis, codomain: EcCurve, lideal: QuatLeftIdeal, rnd: SecureRandom): Int64 {
    return Dim2Id2IsoLvl5.arbitraryIsogenyEvaluation(canonicalBasis, codomain, lideal, rnd)
    }

    public func toHint(basis: EcBasis, curve: EcCurve, torsionEvenPower: Int64): Int64 {
    return EcBasisLvl5.toHint(basis, curve, torsionEvenPower)
    }

}