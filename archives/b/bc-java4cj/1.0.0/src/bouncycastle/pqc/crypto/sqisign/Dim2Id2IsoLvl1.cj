// Dim2Id2IsoLvl1.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Dim2Id2IsoLvl1
// 模块: bouncycastle::pqc::crypto::sqisign

use std::security

class supplies {

    static public func arbitraryIsogenyEvaluation(basis: EcBasis, codomain: EcCurve, lideal: QuatLeftIdeal, random: SecureRandom): Int64 {
    Dim2Id2IsoClapotis.Precomp precomp = buildPrecomp()
    if (precomp == null)        {
            throw new UnsupportedOperationException(
                "dim2id2iso_arbitrary_isogeny_evaluation: lvl1 precomp tables are"
                + " unpopulated (CURVES_WITH_ENDOMORPHISMS alternate entries,"
                + " ALTERNATE_CONNECTING_IDEALS, CONNECTING_IDEALS, or"
                + " QuatRepresentIntegerParamsLvl1.INSTANCES) - this should not happen.") {
    }
    Dim2Id2IsoClapotis.Result result =            Dim2Id2IsoClapotis.idealToIsogenyClapotis(lideal, PrecompLvl1.QUATALG_PINFTY, precomp, random)
    if (result == null) {
        return 0
    }
    EcBasis.copy(basis, result.basis)
    EcCurve.copy(codomain, result.codomain)
    return 1
    }

}