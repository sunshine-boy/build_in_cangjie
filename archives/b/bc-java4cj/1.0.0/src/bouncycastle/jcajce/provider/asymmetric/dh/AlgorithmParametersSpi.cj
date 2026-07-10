// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::pkcs::DHParameter
use bouncycastle::util::Exceptions
use javax::crypto::spec::DHParameterSpec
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
    let dhP: DHParameter = new DHParameter(currentSpec.getP(), currentSpec.getG(), currentSpec.getL())
    try            {
                return dhP.getEncoded(ASN1Encoding.DER);
            }
    catch (IOException e)            {
                throw new RuntimeException("Error encoding DHParameters");
            }
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == DHParameterSpec.class || paramSpec == AlgorithmParameterSpec.class) {
        return currentSpec
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to DH parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof DHParameterSpec))            {
                throw new InvalidParameterSpecException("DHParameterSpec required to initialise a Diffie-Hellman algorithm parameters object") {
    }
    this.currentSpec = (DHParameterSpec)paramSpec
    }

    public func engineToString(): String {
    return "Diffie-Hellman Parameters"
    }

}