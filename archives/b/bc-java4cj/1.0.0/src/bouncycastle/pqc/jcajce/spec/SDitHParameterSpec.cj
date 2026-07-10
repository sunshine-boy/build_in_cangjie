// SDitHParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.SDitHParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class SDitHParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): SDitHParameterSpec {
    if (name == null)        {
            throw new NullPointerException("name cannot be null") {
    }
    let spec: SDitHParameterSpec = (parameters[Strings.toLowerCase(name]) as SDitHParameterSpec)
    if (spec == null)        {
            throw new IllegalArgumentException("unknown parameter name: " + name) {
    }
    return spec
    }

}