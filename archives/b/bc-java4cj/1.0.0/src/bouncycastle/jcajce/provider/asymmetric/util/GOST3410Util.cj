// GOST3410Util.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.GOST3410Util
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::GOST3410Parameters
use bouncycastle::crypto::params::GOST3410PrivateKeyParameters
use bouncycastle::crypto::params::GOST3410PublicKeyParameters
use bouncycastle::jce::interfaces::GOST3410PrivateKey
use bouncycastle::jce::interfaces::GOST3410PublicKey
use bouncycastle::jce::spec::GOST3410PublicKeyParameterSetSpec
use std::security

interface for {

    public func generatePublicKeyParameter(key: PublicKey): AsymmetricKeyParameter {
    if (key instanceof GOST3410PublicKey)        {
            GOST3410PublicKey          k = (GOST3410PublicKey)key;
            GOST3410PublicKeyParameterSetSpec p = k.getParameters().getPublicKeyParameters();
            
            return new GOST3410PublicKeyParameters(k.getY(),
                new GOST3410Parameters(p.getP(), p.getQ(), p.getA())) {
    }
    throw new InvalidKeyException("can't identify GOST3410 public key: " + key.type.getName())
    }

    public func generatePrivateKeyParameter(key: PrivateKey): AsymmetricKeyParameter {
    if (key instanceof GOST3410PrivateKey)        {
            GOST3410PrivateKey         k = (GOST3410PrivateKey)key;
            GOST3410PublicKeyParameterSetSpec p = k.getParameters().getPublicKeyParameters();
            
            return new GOST3410PrivateKeyParameters(k.getX(),
                new GOST3410Parameters(p.getP(), p.getQ(), p.getA())) {
    }
    throw InvalidKeyException("can't identify GOST3410 private key.")
    }

}