// AlgorithmParameterGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.gost.AlgorithmParameterGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::gost

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::GOST3410ParametersGenerator
use bouncycastle::crypto::params::GOST3410Parameters
use bouncycastle::jcajce::provider::asymmetric::util::BaseAlgorithmParameterGeneratorSpi
use bouncycastle::jce::spec::GOST3410ParameterSpec
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use std::security

class AlgorithmParameterGeneratorSpi {

    public func engineInit(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    let pGen: GOST3410ParametersGenerator = GOST3410ParametersGenerator()
    if (random != null)        {
            pGen.init(strength, 2, random) {
    }
    else        {
            pGen.init(strength, 2, CryptoServicesRegistrar.getSecureRandom());
        }
    let p: GOST3410Parameters = pGen.generateParameters()
    var params: AlgorithmParameters
    try        {
            params = createParametersInstance("GOST3410");
            params.init(new GOST3410ParameterSpec(new GOST3410PublicKeyParameterSetSpec(p.getP(), p.getQ(), p.getA())));
        }
    catch (Exception e)        {
            throw new RuntimeException(e.getMessage());
        }
    return params
    }

}