// FrodoParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.FrodoParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::frodo::FrodoParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class FrodoParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): FrodoParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as FrodoParameterSpec)
    }

}