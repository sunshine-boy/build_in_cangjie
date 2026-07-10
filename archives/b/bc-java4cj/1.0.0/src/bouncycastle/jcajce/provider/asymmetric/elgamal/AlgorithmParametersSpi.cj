// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::internal::asn1::oiw::ElGamalParameter
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jce::spec::ElGamalParameterSpec
use bouncycastle::util::Exceptions
use javax::crypto::spec::DHParameterSpec
use std::io
use std::security

class AlgorithmParametersSpi {

    public func engineGetEncoded(): Array<Int8> {
    let elP: ElGamalParameter = new ElGamalParameter(currentSpec.getP(), currentSpec.getG())
    try        {
            return elP.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new RuntimeException("Error encoding ElGamalParameters");
        }
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == ElGamalParameterSpec.class || paramSpec == AlgorithmParameterSpec.class) {
        return currentSpec
    }
    else if (paramSpec == DHParameterSpec.class)        {
            return new DHParameterSpec(currentSpec.getP(), currentSpec.getG());
        }
    throw InvalidParameterSpecException("unknown parameter spec passed to ElGamal parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof ElGamalParameterSpec) && !(paramSpec instanceof DHParameterSpec))        {
            throw new InvalidParameterSpecException("DHParameterSpec required to initialise a ElGamal algorithm parameters object") {
    }
    if (paramSpec instanceof ElGamalParameterSpec)        {
            this.currentSpec = (ElGamalParameterSpec) {
        paramSpec
    }
    else        {
            DHParameterSpec s = (DHParameterSpec)paramSpec;

            this.currentSpec = new ElGamalParameterSpec(s.getP(), s.getG());
        }
    }

    public func engineToString(): String {
    return "ElGamal Parameters"
    }

}