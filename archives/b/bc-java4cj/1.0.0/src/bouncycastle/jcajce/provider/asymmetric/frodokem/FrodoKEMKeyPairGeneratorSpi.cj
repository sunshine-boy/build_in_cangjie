// FrodoKEMKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.frodokem.FrodoKEMKeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::frodokem

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::FrodoKEMKeyPairGenerator
use bouncycastle::crypto::params::FrodoKEMKeyGenerationParameters
use bouncycastle::crypto::params::FrodoKEMParameters
use bouncycastle::crypto::params::FrodoKEMPrivateKeyParameters
use bouncycastle::crypto::params::FrodoKEMPublicKeyParameters
use bouncycastle::jcajce::spec::FrodoKEMParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use std::security

class FrodoKEMKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new FrodoKEMKeyGenerationParameters(random, FrodoKEMParameters.frodokem976shake);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: FrodoKEMPublicKeyParameters = (pair.getPublic() as FrodoKEMPublicKeyParameters)
    let priv: FrodoKEMPrivateKeyParameters = (pair.getPrivate() as FrodoKEMPrivateKeyParameters)
    return new KeyPair(new BCFrodoKEMPublicKey(pub), new BCFrodoKEMPrivateKey(priv))
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof FrodoKEMParameterSpec)        {
            FrodoKEMParameterSpec params = (FrodoKEMParameterSpec)paramSpec;
            return params.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

}