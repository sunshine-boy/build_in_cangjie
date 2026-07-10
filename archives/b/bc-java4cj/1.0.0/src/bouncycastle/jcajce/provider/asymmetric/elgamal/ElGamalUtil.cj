// ElGamalUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.ElGamalUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use bouncycastle::jce::interfaces::ElGamalPrivateKey
use bouncycastle::jce::interfaces::ElGamalPublicKey
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use std::security

interface for {

    public func generatePublicKeyParameter(key: PublicKey): AsymmetricKeyParameter {
    if (key instanceof ElGamalPublicKey)        {
            ElGamalPublicKey    k = (ElGamalPublicKey)key;

            return new ElGamalPublicKeyParameters(k.getY(),
                new ElGamalParameters(k.getParameters().getP(), k.getParameters().getG())) {
    }
    else if (key instanceof DHPublicKey)        {
            DHPublicKey    k = (DHPublicKey)key;

            return new ElGamalPublicKeyParameters(k.getY(),
                new ElGamalParameters(k.getParams().getP(), k.getParams().getG()));
        }
    throw InvalidKeyException("can't identify public key for El Gamal.")
    }

    public func generatePrivateKeyParameter(key: PrivateKey): AsymmetricKeyParameter {
    if (key instanceof ElGamalPrivateKey)        {
            ElGamalPrivateKey    k = (ElGamalPrivateKey)key;

            return new ElGamalPrivateKeyParameters(k.getX(),
                new ElGamalParameters(k.getParameters().getP(), k.getParameters().getG())) {
    }
    else if (key instanceof DHPrivateKey)        {
            DHPrivateKey    k = (DHPrivateKey)key;

            return new ElGamalPrivateKeyParameters(k.getX(),
                new ElGamalParameters(k.getParams().getP(), k.getParams().getG()));
        }
    throw InvalidKeyException("can't identify private key for El Gamal.")
    }

}