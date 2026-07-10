// KyberKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.kyber.KyberKeyPairGeneratorSpi
// 模块: bouncycastle::pqc::jcajce::provider::kyber

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::MLKEMKeyPairGenerator
use bouncycastle::crypto::params::MLKEMKeyGenerationParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::crypto::params::MLKEMPrivateKeyParameters
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::pqc::jcajce::spec::KyberParameterSpec
use bouncycastle::util::Strings
use std::collection
use std::security

class KyberKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof KyberParameterSpec)        {
            KyberParameterSpec kyberParams = (KyberParameterSpec)paramSpec;
            return kyberParams.getName() {
    }
    else        {
            return Strings.toLowerCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (kyberParameters != null)
            {
                param = new MLKEMKeyGenerationParameters(random, kyberParameters);
            }
            else
            {
                param = new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_1024);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: MLKEMPublicKeyParameters = (pair.getPublic() as MLKEMPublicKeyParameters)
    let priv: MLKEMPrivateKeyParameters = (pair.getPrivate() as MLKEMPrivateKeyParameters)
    return new KeyPair(new BCKyberPublicKey(pub), new BCKyberPrivateKey(priv))
    }

}