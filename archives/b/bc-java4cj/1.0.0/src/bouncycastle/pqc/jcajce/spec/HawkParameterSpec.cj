// HawkParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.HawkParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::hawk::HawkParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class HawkParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): HawkParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as HawkParameterSpec)
    }

}