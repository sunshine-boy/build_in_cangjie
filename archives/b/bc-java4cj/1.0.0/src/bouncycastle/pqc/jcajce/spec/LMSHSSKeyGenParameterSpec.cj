// LMSHSSKeyGenParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.LMSHSSKeyGenParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use std::security

class LMSHSSKeyGenParameterSpec {

    public func getLMSSpecs(): Array<LMSKeyGenParameterSpec> {
    return specs.clone()
    }

}