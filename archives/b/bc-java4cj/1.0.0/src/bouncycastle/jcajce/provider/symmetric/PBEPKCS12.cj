// PBEPKCS12.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.PBEPKCS12
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use javax::crypto::spec::PBEParameterSpec
use std::io
use std::security

class PBEPKCS12 {

    public func engineGetEncoded(): Array<Int8> {
    try            {
                return params.getEncoded(ASN1Encoding.DER);
            }
    catch (IOException e)            {
                throw new RuntimeException("Oooops! " + e.toString());
            }
    }

    public func localEngineGetParameterSpec(paramSpec: Type): AlgorithmParameterSpec {
    if (paramSpec == PBEParameterSpec.class || paramSpec == AlgorithmParameterSpec.class)            {
                return new PBEParameterSpec(params.getIV(),
                    params.getIterations().intValue()) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to PKCS12 PBE parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof PBEParameterSpec))            {
                throw new InvalidParameterSpecException("PBEParameterSpec required to initialise a PKCS12 PBE parameters algorithm parameters object") {
    }
    let pbeSpec: PBEParameterSpec = (paramSpec as PBEParameterSpec)
    this.params = new PKCS12PBEParams(pbeSpec.getSalt(),                pbeSpec.getIterationCount())
    }

    public func engineToString(): String {
    return "PKCS12 PBE Parameters"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.PKCS12PBE", PREFIX + "$AlgParams")
    }

}