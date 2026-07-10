// AlgorithmParameterGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.AlgorithmParameterGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::DHParametersGenerator
use bouncycastle::crypto::params::DHParameters
use bouncycastle::jcajce::provider::asymmetric::util::BaseAlgorithmParameterGeneratorSpi
use bouncycastle::jcajce::provider::asymmetric::util::PrimeCertaintyCalculator
use javax::crypto::spec::DHGenParameterSpec
use javax::crypto::spec::DHParameterSpec
use std::security

class AlgorithmParameterGeneratorSpi {

    public func engineInit(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let pGen: DHParametersGenerator = DHParametersGenerator()
    let certainty: Int64 = PrimeCertaintyCalculator.getDefaultCertainty(strength)
    pGen.init(strength, certainty, CryptoServicesRegistrar.getSecureRandom(random))
    let p: DHParameters = pGen.generateParameters()
    var params: AlgorithmParameters
    try        {
            params = createParametersInstance("DH");
            params.init(new DHParameterSpec(p.getP(), p.getG(), l));
        }
    catch (Exception e)        {
            throw new RuntimeException(e.getMessage());
        }
    return params
    }

}