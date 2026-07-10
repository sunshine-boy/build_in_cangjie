// MLKEMParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.MLKEMParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class MLKEMParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): MLKEMParameterSpec {
    if (name == null)        {
            throw new NullPointerException("name cannot be null") {
    }
    let parameterSpec: MLKEMParameterSpec = (parameters[Strings.toLowerCase(name]) as MLKEMParameterSpec)
    if (parameterSpec == null)        {
            throw new IllegalArgumentException("unknown parameter name: " + name) {
    }
    return parameterSpec
    }

}