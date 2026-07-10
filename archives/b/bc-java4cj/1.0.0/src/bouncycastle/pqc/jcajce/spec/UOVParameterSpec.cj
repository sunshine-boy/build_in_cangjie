// UOVParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.UOVParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class UOVParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): UOVParameterSpec {
    if (name == null) {
        return null
    }
    return (parameters[Strings.toLowerCase(name]) as UOVParameterSpec)
    }

}