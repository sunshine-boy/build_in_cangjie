// PBEPBKDF1.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.PBEPBKDF1
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::pkcs::PBEParameter
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BaseAlgorithmParameters
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use javax::crypto::spec::PBEParameterSpec
use std::io
use std::security

class PBEPBKDF1 {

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
                return new PBEParameterSpec(params.getSalt(),
                                params.getIterationCount().intValue()) {
    }
    throw InvalidParameterSpecException("unknown parameter spec passed to PBKDF1 PBE parameters object.")
    }

    public func engineInit(paramSpec: AlgorithmParameterSpec) {
    if (!(paramSpec instanceof PBEParameterSpec))            {
                throw new InvalidParameterSpecException("PBEParameterSpec required to initialise a PBKDF1 PBE parameters algorithm parameters object") {
    }
    let pbeSpec: PBEParameterSpec = (paramSpec as PBEParameterSpec)
    this.params = new PBEParameter(pbeSpec.getSalt(),                                pbeSpec.getIterationCount())
    }

    public func engineToString(): String {
    return "PBKDF1 Parameters"
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("AlgorithmParameters.PBKDF1", PREFIX + "$AlgParams")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.pbeWithMD2AndDES_CBC, "PBKDF1")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC, "PBKDF1")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.pbeWithMD5AndRC2_CBC, "PBKDF1")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, "PBKDF1")
    provider.addAlgorithm("Alg.Alias.AlgorithmParameters." + PKCSObjectIdentifiers.pbeWithSHA1AndRC2_CBC, "PBKDF1")
    }

}