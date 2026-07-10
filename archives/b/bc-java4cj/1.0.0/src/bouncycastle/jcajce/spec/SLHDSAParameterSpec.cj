// SLHDSAParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.SLHDSAParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class SLHDSAParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): SLHDSAParameterSpec {
    if (name == null)        {
            throw new NullPointerException("name cannot be null") {
    }
    let parameterSpec: SLHDSAParameterSpec = (parameters[Strings.toLowerCase(name]) as SLHDSAParameterSpec)
    if (parameterSpec == null)        {
            throw new IllegalArgumentException("unknown parameter name: " + name) {
    }
    return parameterSpec
    }

}