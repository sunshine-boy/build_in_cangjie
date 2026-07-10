// HaetaeParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.HaetaeParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::haetae::HAETAEParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class HaetaeParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): HaetaeParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as HaetaeParameterSpec)
    }

}