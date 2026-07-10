// AIMerParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.AIMerParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::aimer::AIMerParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class AIMerParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): AIMerParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as AIMerParameterSpec)
    }

}