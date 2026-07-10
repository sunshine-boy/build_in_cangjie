// KMACAlgorithmParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.digest.KMACAlgorithmParameters
// 模块: bouncycastle::jcajce::provider::digest

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::nist::KMACwithSHAKE128_params
use bouncycastle::asn1::nist::KMACwithSHAKE256_params
use bouncycastle::jcajce::spec::KMACParameterSpec
use bouncycastle::util::Exceptions
use std::io
use std::security

class KMACAlgorithmParameters {

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof KMACParameterSpec))        {
            throw new InvalidParameterSpecException(
                "KMACParameterSpec required to initialize a KMAC algorithm parameters object") {
    }
    this.currentSpec = (KMACParameterSpec)paramSpec
    }

    public func engineGetEncoded(): Array<Int8> {
    if (currentSpec == null)        {
            throw new IOException("no parameter spec available") {
    }
    return encodeSpec(currentSpec)
    }

    public func engineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == null)        {
            throw new NullPointerException("argument to getParameterSpec must not be null") {
    }
    if (paramSpec == KMACParameterSpec.class || paramSpec == AlgorithmParameterSpec.class) {
        return currentSpec
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to KMAC parameters object")
    }

    public func engineToString(): String {
    return "KMAC Parameters"
    }

    static public func isASN1FormatString(format: String): Bool {
    return format == null || format == "ASN.1" || format.equalsIgnoreCase("X.509")
    }

    public func encodeSpec(spec: KMACParameterSpec): Array<Int8> {
    return new KMACwithSHAKE128_params(spec.getMacSizeInBits(), spec.getCustomizationString())                .getEncoded(ASN1Encoding.DER)
    }

    public func decodeSpec(encoded: Array<Int8>): KMACParameterSpec {
    let params: KMACwithSHAKE128_params = KMACwithSHAKE128_params.getInstance(encoded)
    return new KMACParameterSpec(params.getOutputLength(), params.getCustomizationString())
    }

}