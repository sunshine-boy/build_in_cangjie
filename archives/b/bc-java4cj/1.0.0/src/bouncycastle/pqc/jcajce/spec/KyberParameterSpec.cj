// KyberParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class KyberParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): KyberParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as KyberParameterSpec)
    }

}