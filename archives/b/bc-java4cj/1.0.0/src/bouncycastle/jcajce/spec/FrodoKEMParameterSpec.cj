// FrodoKEMParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.FrodoKEMParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class FrodoKEMParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): FrodoKEMParameterSpec {
    if (name == null)        {
            throw new NullPointerException("name cannot be null") {
    }
    let parameterSpec: FrodoKEMParameterSpec = (parameters[Strings.toLowerCase(name]) as FrodoKEMParameterSpec)
    if (parameterSpec == null)        {
            throw new IllegalArgumentException("unknown parameter name: " + name) {
    }
    return parameterSpec
    }

}