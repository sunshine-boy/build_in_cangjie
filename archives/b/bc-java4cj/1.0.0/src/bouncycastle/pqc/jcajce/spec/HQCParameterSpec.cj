// HQCParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.HQCParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::hqc::HQCParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class HQCParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): HQCParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as HQCParameterSpec)
    }

}