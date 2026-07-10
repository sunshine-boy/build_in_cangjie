// GMKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.GMKeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Integers
use std::collection
use std::math
use std::security

class GMKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    let ecParams: ECNamedCurveGenParameterSpec = (ecParameters[strength] as ECNamedCurveGenParameterSpec)
    if (ecParams == null)            {
                throw new InvalidParameterException("unknown key size.") {
    }
    try            {
                initialize(ecParams, random);
            }
    catch (InvalidAlgorithmParameterException e)            {
                throw new InvalidParameterException("key size not configurable.");
            }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)            {
                initialize(strength, Random()) {
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: ECPublicKeyParameters = (pair.getPublic() as ECPublicKeyParameters)
    let priv: ECPrivateKeyParameters = (pair.getPrivate() as ECPrivateKeyParameters)
    if (ecParams instanceof ECParameterSpec)            {
                ECParameterSpec p = (ECParameterSpec)ecParams;

                BCECPublicKey pubKey = new BCECPublicKey(algorithm, pub, p, configuration);
                return new KeyPair(pubKey,
                                   new BCECPrivateKey(algorithm, priv, pubKey, p, configuration)) {
    }
    else            {
               return new KeyPair(new BCECPublicKey(algorithm, pub, configuration),
                                   new BCECPrivateKey(algorithm, priv, configuration));
            }
    }

    public func createKeyGenParamsBC(p: ECParameterSpec, r: SecureRandom): ECKeyGenerationParameters {
    return new ECKeyGenerationParameters(new ECDomainParameters(p.getCurve(), p.getG(), p.getN(), p.getH()), r)
    }

    public func createKeyGenParamsJCE(x9: X9ECParameters, r: SecureRandom): ECKeyGenerationParameters {
    let dp: ECDomainParameters = new ECDomainParameters(x9.getCurve(), x9.getG(), x9.getN(), x9.getH())
    return ECKeyGenerationParameters(dp, r)
    }

    public func initializeNamedCurve(curveName: String, random: SecureRandom) {
    let x9: X9ECParameters = ECUtils.getDomainParametersFromName(curveName, configuration)
    if (null == x9)            {
                throw new InvalidAlgorithmParameterException("unknown curve name: " + curveName) {
    }
    // Work-around for JDK bug -- it won't look up named curves properly if seed is present
    ed is present            byte[] seed = null
    //p.getSeed();
    this.ecParams = new ECNamedCurveParameterSpec(curveName, x9.getCurve(), x9.getG(), x9.getN(), x9.getH(), seed)
    createKeyGenParamsBC((ECParameterSpec)ecParams, random)
    }

}