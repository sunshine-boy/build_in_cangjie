// LMSHSSParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.LMSHSSParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use std::security

class LMSHSSParameterSpec {

    public func getLMSSpecs(): Array<LMSParameterSpec> {
    return specs.clone()
    }

}