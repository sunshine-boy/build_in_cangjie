// Dim2Id2IsoLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Dim2Id2IsoLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

use std::security

class Dim2Id2IsoLvl3 {

    static public func arbitraryIsogenyEvaluation(basis: EcBasis, codomain: EcCurve, lideal: QuatLeftIdeal, random: SecureRandom): Int64 {
    Dim2Id2IsoClapotis.Result result =            Dim2Id2IsoClapotis.idealToIsogenyClapotis(                lideal, QuatRepresentIntegerParamsLvl3.QUATALG_PINFTY,                buildPrecomp(), random)
    if (result == null) {
        return 0
    }
    EcBasis.copy(basis, result.basis)
    EcCurve.copy(codomain, result.codomain)
    return 1
    }

}