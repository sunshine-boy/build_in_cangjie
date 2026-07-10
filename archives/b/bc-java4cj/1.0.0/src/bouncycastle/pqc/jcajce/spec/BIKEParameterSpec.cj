// BIKEParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.BIKEParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::legacy::bike::BIKEParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class BIKEParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): BIKEParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as BIKEParameterSpec)
    }

}