// MLDSAParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.MLDSAParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class MLDSAParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): MLDSAParameterSpec {
    if (name == null)        {
            throw new NullPointerException("name cannot be null") {
    }
    let parameterSpec: MLDSAParameterSpec = (parameters[Strings.toLowerCase(name]) as MLDSAParameterSpec)
    if (parameterSpec == null)        {
            throw new IllegalArgumentException("unknown parameter name: " + name) {
    }
    return parameterSpec
    }

}