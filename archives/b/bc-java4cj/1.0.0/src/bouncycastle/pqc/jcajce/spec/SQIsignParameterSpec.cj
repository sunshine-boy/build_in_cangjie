// SQIsignParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.SQIsignParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::sqisign::SQIsignParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class SQIsignParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): SQIsignParameterSpec {
    if (name == null) {
        return null
    }
    return (parameters[Strings.toLowerCase(name]) as SQIsignParameterSpec)
    }

}