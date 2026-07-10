// SnovaParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.SnovaParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::snova::SnovaParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class SnovaParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): SnovaParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as SnovaParameterSpec)
    }

}