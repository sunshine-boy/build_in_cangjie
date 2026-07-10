// AlgorithmParameterGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.AlgorithmParameterGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::ElGamalParametersGenerator
use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::jcajce::provider::asymmetric::util::BaseAlgorithmParameterGeneratorSpi
use javax::crypto::spec::DHGenParameterSpec
use javax::crypto::spec::DHParameterSpec
use std::security

class AlgorithmParameterGeneratorSpi {

    public func engineInit(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let pGen: ElGamalParametersGenerator = ElGamalParametersGenerator()
    if (random != null)        {
            pGen.init(strength, 20, random) {
    }
    else        {
            pGen.init(strength, 20, CryptoServicesRegistrar.getSecureRandom());
        }
    let p: ElGamalParameters = pGen.generateParameters()
    var params: AlgorithmParameters
    try        {
            params = createParametersInstance("ElGamal");
            params.init(new DHParameterSpec(p.getP(), p.getG(), l));
        }
    catch (Exception e)        {
            throw new RuntimeException(e.getMessage());
        }
    return params
    }

}