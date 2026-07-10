// DHUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.DHUtil
// 模块: bouncycastle::jce::provider

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use std::security

interface for {

    public func generatePublicKeyParameter(key: PublicKey): AsymmetricKeyParameter {
    if (key instanceof DHPublicKey)        {
            DHPublicKey    k = (DHPublicKey)key;

            return new DHPublicKeyParameters(k.getY(),
                new DHParameters(k.getParams().getP(), k.getParams().getG(), null, k.getParams().getL())) {
    }
    throw InvalidKeyException("can't identify DH public key.")
    }

    public func generatePrivateKeyParameter(key: PrivateKey): AsymmetricKeyParameter {
    if (key instanceof DHPrivateKey)        {
            DHPrivateKey    k = (DHPrivateKey)key;

            return new DHPrivateKeyParameters(k.getX(),
                new DHParameters(k.getParams().getP(), k.getParams().getG(), null, k.getParams().getL())) {
    }
    throw InvalidKeyException("can't identify DH private key.")
    }

}