// MayoParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.MayoParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::mayo::MayoParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class MayoParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): MayoParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as MayoParameterSpec)
    }

}