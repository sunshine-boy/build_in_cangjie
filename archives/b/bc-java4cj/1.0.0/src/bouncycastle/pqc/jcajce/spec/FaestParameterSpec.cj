// FaestParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.FaestParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::pqc::crypto::faest::FaestParameters
use bouncycastle::util::Strings
use std::collection
use std::security

class FaestParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): FaestParameterSpec {
    return (parameters[Strings.toLowerCase(name]) as FaestParameterSpec)
    }

}