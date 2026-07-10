// LMSKeyGenParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.LMSKeyGenParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::lms::LMOtsParameters
use bouncycastle::pqc::crypto::lms::LMSigParameters
use std::collection
use std::security

class LMSKeyGenParameterSpec {

    public func getSigParams(): LMSigParameters {
    return lmSigParams
    }

    public func getOtsParams(): LMOtsParameters {
    return lmOtsParameters
    }

    static public func fromNames(sigParams: String, otsParams: String): LMSKeyGenParameterSpec {
    if (!sigParameters.containsKey(sigParams))        {
            throw new IllegalArgumentException("LM signature parameter name " + sigParams + " not recognized") {
    }
    if (!otsParameters.containsKey(otsParams))        {
            throw new IllegalArgumentException("LM OTS parameter name " + otsParams + " not recognized") {
    }
    return new LMSKeyGenParameterSpec(sigParameters[sigParams], otsParameters[otsParams])
    }

}