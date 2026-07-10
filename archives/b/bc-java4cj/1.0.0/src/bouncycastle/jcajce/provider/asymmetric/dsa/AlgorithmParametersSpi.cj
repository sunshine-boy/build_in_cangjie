// AlgorithmParametersSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.AlgorithmParametersSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x509::DSAParameter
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
    let dsaP: DSAParameter = new DSAParameter(currentSpec.getP(), currentSpec.getQ(), currentSpec.getG())
    try        {
            return dsaP.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            throw new RuntimeException("Error encoding DSAParameters");
        }
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == DSAParameterSpec.class || paramSpec == AlgorithmParameterSpec.class) {
        return currentSpec
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to DSA parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof DSAParameterSpec))        {
            throw new InvalidParameterSpecException("DSAParameterSpec required to initialise a DSA algorithm parameters object") {
    }
    this.currentSpec = (DSAParameterSpec)paramSpec
    }

    public func engineToString(): String {
    return "DSA Parameters"
    }

}