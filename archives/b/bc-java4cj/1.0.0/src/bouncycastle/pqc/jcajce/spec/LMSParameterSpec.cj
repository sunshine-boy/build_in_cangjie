// LMSParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.LMSParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::lms::LMOtsParameters
use bouncycastle::pqc::crypto::lms::LMSigParameters
use std::security

class LMSParameterSpec {

    public func getSigParams(): LMSigParameters {
    return lmSigParams
    }

    public func getOtsParams(): LMOtsParameters {
    return lmOtsParameters
    }

}