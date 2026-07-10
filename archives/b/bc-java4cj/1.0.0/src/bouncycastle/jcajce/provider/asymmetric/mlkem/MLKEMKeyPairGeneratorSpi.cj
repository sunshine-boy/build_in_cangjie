// MLKEMKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mlkem.MLKEMKeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mlkem

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::MLKEMKeyPairGenerator
use bouncycastle::crypto::params::MLKEMKeyGenerationParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::jcajce::spec::MLKEMParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use std::security

class MLKEMKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            param = new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768);

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: MLKEMPublicKeyParameters = (pair.getPublic() as MLKEMPublicKeyParameters)
    let priv: MLKEMPrivateKeyParameters = (pair.getPrivate() as MLKEMPrivateKeyParameters)
    return new KeyPair(new BCMLKEMPublicKey(pub), new BCMLKEMPrivateKey(priv))
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof MLKEMParameterSpec)        {
            MLKEMParameterSpec params = (MLKEMParameterSpec)paramSpec;
            return params.getName() {
    }
    else        {
            return Strings.toUpperCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

}