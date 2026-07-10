// NTRUPlusParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.NTRUPlusParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::ntruplus::NTRUPlusParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class NTRUPlusParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): NTRUPlusParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as NTRUPlusParameterSpec)
    }

}