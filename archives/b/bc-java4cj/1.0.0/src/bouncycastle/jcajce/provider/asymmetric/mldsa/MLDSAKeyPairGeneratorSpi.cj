// MLDSAKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mldsa.MLDSAKeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mldsa

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::MLDSAKeyPairGenerator
use bouncycastle::crypto::params::MLDSAKeyGenerationParameters
use bouncycastle::crypto::params::MLDSAParameters
use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::MLDSAPublicKeyParameters
use bouncycastle::jcajce::spec::MLDSAParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use std::security

class MLDSAKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (this.getAlgorithm().startsWith("HASH"))
            {
                param = new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_87_with_sha512);
            }
            else
            {
                param = new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_87);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: MLDSAPublicKeyParameters = (pair.getPublic() as MLDSAPublicKeyParameters)
    let priv: MLDSAPrivateKeyParameters = (pair.getPrivate() as MLDSAPrivateKeyParameters)
    return new KeyPair(new BCMLDSAPublicKey(pub), new BCMLDSAPrivateKey(priv))
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof MLDSAParameterSpec)        {
            MLDSAParameterSpec params = (MLDSAParameterSpec)paramSpec;
            return params.getName() {
    }
    else        {
            return Strings.toUpperCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

}