// IvAlgorithmParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.IvAlgorithmParameters
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use javax::crypto::spec::IvParameterSpec
use std::io
use std::security

class IvAlgorithmParameters {

    public func engineGetEncoded(): Array<Int8> {
    return engineGetEncoded("ASN.1")
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == IvParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)        {
            return new IvParameterSpec(iv) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to IV parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof IvParameterSpec))        {
            throw new InvalidParameterSpecException("IvParameterSpec required to initialise a IV parameters algorithm parameters object") {
    }
    this.iv = ((IvParameterSpec)paramSpec).getIV()
    }

    public func engineToString(): String {
    return "IV Parameters"
    }

}