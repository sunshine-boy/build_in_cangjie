// FalconParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::falcon::FalconParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class FalconParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): FalconParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as FalconParameterSpec)
    }

}