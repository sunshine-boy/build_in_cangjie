// SNTRUPrimeParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.SNTRUPrimeParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class SNTRUPrimeParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): SNTRUPrimeParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as SNTRUPrimeParameterSpec)
    }

}