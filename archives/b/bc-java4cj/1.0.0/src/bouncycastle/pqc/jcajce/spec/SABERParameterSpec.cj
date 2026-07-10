// SABERParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.SABERParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::saber::SABERParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class SABERParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): SABERParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as SABERParameterSpec)
    }

}