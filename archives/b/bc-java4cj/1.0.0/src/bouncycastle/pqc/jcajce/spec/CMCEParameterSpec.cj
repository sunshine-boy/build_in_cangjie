// CMCEParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.CMCEParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::cmce::CMCEParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class CMCEParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): CMCEParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as CMCEParameterSpec)
    }

}