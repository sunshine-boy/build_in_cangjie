// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost

use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    if (ecParams != null)        {
            param = new ECKeyGenerationParameters(new ECDomainParameters(ecParams.getCurve(), ecParams.getG(), ecParams.getN()), random);

            engine.init(param) {
        ;
            initialised = true
    }
    else        {
            throw new InvalidParameterException("unknown key size.");
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            throw new IllegalStateException("EC Key Pair Generator not initialised") {
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: ECPublicKeyParameters = (pair.getPublic() as ECPublicKeyParameters)
    let priv: ECPrivateKeyParameters = (pair.getPrivate() as ECPrivateKeyParameters)
    if (ecParams == null)        {
            return new KeyPair(new BCECGOST3410PublicKey(algorithm, pub),
                new BCECGOST3410PrivateKey(algorithm, priv)) {
    }
    else         {
            ECParameterSpec p = (ECParameterSpec)ecParams;

            BCECGOST3410PublicKey pubKey = new BCECGOST3410PublicKey(algorithm, pub, p);
            return new KeyPair(pubKey,
                new BCECGOST3410PrivateKey(algorithm, priv, pubKey, p));
        }
    }

}