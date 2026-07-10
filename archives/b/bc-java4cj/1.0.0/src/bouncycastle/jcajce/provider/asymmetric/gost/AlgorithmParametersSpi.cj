// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.gost.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::gost

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::jce::spec::GOST3410ParameterSpec
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use bouncycastle::util::Exceptions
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
    let gost3410P: GOST3410PublicKeyAlgParameters = new GOST3410PublicKeyAlgParameters(new ASN1ObjectIdentifier(currentSpec.getPublicKeyParamSetOID()), new ASN1ObjectIdentifier(currentSpec.getDigestParamSetOID()), new ASN1ObjectIdentifier(currentSpec.getEncryptionParamSetOID()))
    try        {
            return gost3410P.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new RuntimeException("Error encoding GOST3410Parameters");
        }
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == GOST3410PublicKeyParameterSetSpec.class || paramSpec == AlgorithmParameterSpec.class) {
        return currentSpec
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to GOST3410 parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof GOST3410ParameterSpec))        {
            throw new InvalidParameterSpecException("GOST3410ParameterSpec required to initialise a GOST3410 algorithm parameters object") {
    }
    this.currentSpec = (GOST3410ParameterSpec)paramSpec
    }

    public func engineToString(): String {
    return "GOST3410 Parameters"
    }

}