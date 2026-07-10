// MQOMParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.spec.MQOMParameterSpec
// 模块: bouncycastle::pqc::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class MQOMParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): MQOMParameterSpec {
    if (name == null)        {
            throw new NullPointerException("name cannot be null") {
    }
    let spec: MQOMParameterSpec = (parameters[Strings.toLowerCase(name]) as MQOMParameterSpec)
    if (spec == null)        {
            throw new IllegalArgumentException("unknown parameter name: " + name) {
    }
    return spec
    }

}