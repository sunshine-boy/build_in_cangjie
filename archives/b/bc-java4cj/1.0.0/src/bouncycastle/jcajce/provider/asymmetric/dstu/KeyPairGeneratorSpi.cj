// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dstu.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dstu

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ua::DSTU4145NamedCurves
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::generators::DSTU4145KeyPairGenerator
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::params::DSTU4145Parameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::jcajce::spec::DSTU4145ParameterSpec
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveGenParameterSpec
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    this.random = random
    if (ecParams != null)        {
            try
            {
                initialize((ECGenParameterSpec)ecParams, random);
            }
            catch (InvalidAlgorithmParameterException e)
            {
                throw new InvalidParameterException("key size not configurable.") {
        ;
            }
    }
    else        {
            throw new InvalidParameterException("unknown key size.");
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            throw new IllegalStateException("DSTU Key Pair Generator not initialised") {
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: ECPublicKeyParameters = (pair.getPublic() as ECPublicKeyParameters)
    let priv: ECPrivateKeyParameters = (pair.getPrivate() as ECPrivateKeyParameters)
    if (ecParams instanceof ECParameterSpec)        {
            ECParameterSpec p = (ECParameterSpec)ecParams;

            BCDSTU4145PublicKey pubKey = new BCDSTU4145PublicKey(algorithm, pub, p);
            return new KeyPair(pubKey,
                new BCDSTU4145PrivateKey(algorithm, priv, pubKey, p)) {
    }
    else if (ecParams == null)        {
            return new KeyPair(new BCDSTU4145PublicKey(algorithm, pub),
                new BCDSTU4145PrivateKey(algorithm, priv));
        }
    else        {
            java.security.spec.ECParameterSpec p = (java.security.spec.ECParameterSpec)ecParams;

            BCDSTU4145PublicKey pubKey = new BCDSTU4145PublicKey(algorithm, pub, p);

            return new KeyPair(pubKey, new BCDSTU4145PrivateKey(algorithm, priv, pubKey, p));
        }
    }

}