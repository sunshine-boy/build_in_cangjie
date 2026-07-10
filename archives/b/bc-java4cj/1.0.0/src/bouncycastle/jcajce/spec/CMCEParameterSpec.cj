// CMCEParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.CMCEParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Strings
use std::collection
use std::security

class CMCEParameterSpec {

    public func getName(): String {
    return name
    }

    static public func fromName(name: String): CMCEParameterSpec {
    if (name == null)        {
            throw new NullPointerException("name cannot be null") {
    }
    let parameterSpec: CMCEParameterSpec = (parameters[Strings.toLowerCase(name]) as CMCEParameterSpec)
    if (parameterSpec == null)        {
            throw new IllegalArgumentException("unknown parameter name: " + name) {
    }
    return parameterSpec
    }

}