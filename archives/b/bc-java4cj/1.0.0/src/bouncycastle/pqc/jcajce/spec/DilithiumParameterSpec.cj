// DilithiumParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class DilithiumParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): DilithiumParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as DilithiumParameterSpec)
    }

}