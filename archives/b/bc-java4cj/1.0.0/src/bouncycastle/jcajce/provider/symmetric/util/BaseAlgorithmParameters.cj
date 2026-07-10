// BaseAlgorithmParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.BaseAlgorithmParameters
// 模块: bouncycastle::jcajce::provider::symmetric::util

use std::security

class BaseAlgorithmParameters {

    public func isASN1FormatString(format: String): Bool {
    return format == null || format == "ASN.1"
    }

    public func engineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == null)        {
            throw new NullPointerException("argument to getParameterSpec must not be null") {
    }
    return localEngineGetParameterSpec(paramSpec)
    }

}