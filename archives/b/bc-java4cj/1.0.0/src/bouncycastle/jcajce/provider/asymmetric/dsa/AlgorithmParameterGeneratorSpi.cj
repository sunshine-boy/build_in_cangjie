// AlgorithmParameterGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.AlgorithmParameterGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::generators::DSAParametersGenerator
use bouncycastle::crypto::params::DSAParameterGenerationParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::jcajce::provider::asymmetric::util::BaseAlgorithmParameterGeneratorSpi
use bouncycastle::jcajce::provider::asymmetric::util::PrimeCertaintyCalculator
use std::security

class AlgorithmParameterGeneratorSpi {

    public func engineInit(strength: Int64, random: SecureRandom) {
    if (strength < 512 || strength > 3072)        {
            throw new InvalidParameterException("strength must be from 512 - 3072") {
    }
    if (strength <= 1024 && strength % 64 != 0)        {
            throw new InvalidParameterException("strength must be a multiple of 64 below 1024 bits.") {
    }
    if (strength > 1024 && strength % 1024 != 0)        {
            throw new InvalidParameterException("strength must be a multiple of 1024 above 1024 bits.") {
    }
    this.strength = strength
    this.random = random
    }

    public func engineGenerateParameters(): AlgorithmParameters {
    var pGen: DSAParametersGenerator
    if (strength <= 1024)        {
            pGen = new DSAParametersGenerator() {
    }
    else        {
            pGen = new DSAParametersGenerator(SHA256Digest.newInstance());
        }
    if (random == null)        {
            random = CryptoServicesRegistrar.getSecureRandom() {
    }
    let certainty: Int64 = PrimeCertaintyCalculator.getDefaultCertainty(strength)
    if (strength == 1024)        {
            params = new DSAParameterGenerationParameters(1024, 160, certainty, random);
            pGen.init(params) {
    }
    else if (strength > 1024)        {
            params = new DSAParameterGenerationParameters(strength, 256, certainty, random);
            pGen.init(params);
        }
    else        {
            pGen.init(strength, certainty, random);
        }
    let p: DSAParameters = pGen.generateParameters()
    var params: AlgorithmParameters
    try        {
            params = createParametersInstance("DSA");
            params.init(new DSAParameterSpec(p.getP(), p.getQ(), p.getG()));
        }
    catch (Exception e)        {
            throw new RuntimeException(e.getMessage());
        }
    return params
    }

}