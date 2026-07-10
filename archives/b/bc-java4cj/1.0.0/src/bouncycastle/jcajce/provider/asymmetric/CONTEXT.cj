// CONTEXT.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.CONTEXT
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use bouncycastle::jcajce::spec::ContextParameterSpec
use std::io
use std::security

class CONTEXT {

    public func isASN1FormatString(format: String): Bool {
    return format == null || format == "ASN.1"
    }

    public func engineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == null)            {
                throw new NullPointerException("argument to getParameterSpec must not be null") {
    }
    if (paramSpec != ContextParameterSpec.class)            {
                throw new IllegalArgumentException("argument to getParameterSpec must be ContextParameterSpec.class") {
    }
    return contextParameterSpec
    }

    public func engineInit(algorithmParameterSpec: AlgorithmParameterSpec) {
    if (!(algorithmParameterSpec instanceof ContextParameterSpec))            {
                throw new IllegalArgumentException("argument to engineInit must be a ContextParameterSpec") {
    }
    this.contextParameterSpec = (ContextParameterSpec)algorithmParameterSpec
    }

    public func engineGetEncoded(): Array<Int8> {
    throw Error("not implemented")
    }

    public func engineToString(): String {
    return "ContextParameterSpec"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.CONTEXT", PREFIX + "ContextAlgorithmParametersSpi")
    }

}