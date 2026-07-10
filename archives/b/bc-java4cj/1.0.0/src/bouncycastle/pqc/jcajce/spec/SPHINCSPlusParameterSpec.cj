// SPHINCSPlusParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.SPHINCSPlusParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class SPHINCSPlusParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): SPHINCSPlusParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as SPHINCSPlusParameterSpec)
    }

}