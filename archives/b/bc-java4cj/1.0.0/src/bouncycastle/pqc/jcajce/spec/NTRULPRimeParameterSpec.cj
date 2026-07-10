// NTRULPRimeParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.NTRULPRimeParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::ntruprime::NTRULPRimeParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class NTRULPRimeParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): NTRULPRimeParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as NTRULPRimeParameterSpec)
    }

}