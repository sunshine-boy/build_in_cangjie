// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::pkcs::RSAESOAEPparams
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use std::io
use std::security

class AlgorithmParametersSpi {

    public func isASN1FormatString(format: String): Bool {
    return format == null || format == "ASN.1"
    }

    public func engineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == null)        {
            throw new NullPointerException("argument to getParameterSpec must not be null") {
    }
    return localEngineGetParameterSpec(paramSpec)
    }

    public func engineGetEncoded(): Array<Int8> {
    return null
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == AlgorithmParameterSpec.class) {
        return currentSpec
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to OAEP parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    this.currentSpec = paramSpec
    }

    public func engineToString(): String {
    return "OAEP Parameters"
    }

}