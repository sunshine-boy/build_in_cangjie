// JDKAlgorithmParameters.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JDKAlgorithmParameters
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::pkcs::RC2CBCParameter
use bouncycastle::internal::asn1::misc::CAST5CBCParameters
use bouncycastle::jce::spec::IESParameterSpec
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use std::io
use std::security

class JDKAlgorithmParameters {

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
    return engineGetEncoded("ASN.1")
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == IvParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)            {
                return new IvParameterSpec(iv) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to IV parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof IvParameterSpec))            {
                throw new InvalidParameterSpecException("IvParameterSpec required to initialise a IV parameters algorithm parameters object") {
    }
    this.iv = ((IvParameterSpec)paramSpec).getIV()
    }

    public func engineToString(): String {
    return "IV Parameters"
    }

}