// SLHDSAKeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.slhdsa.SLHDSAKeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::slhdsa

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::SLHDSAKeyPairGenerator
use bouncycastle::crypto::params::SLHDSAKeyGenerationParameters
use bouncycastle::crypto::params::SLHDSAParameters
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::crypto::params::SLHDSAPublicKeyParameters
use bouncycastle::jcajce::spec::SLHDSAParameterSpec
use bouncycastle::jcajce::util::SpecUtil
use bouncycastle::util::Strings
use std::collection
use std::security

class SLHDSAKeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    throw Error("use AlgorithmParameterSpec")
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            if (this.getAlgorithm().startsWith("HASH"))
            {
                param = new SLHDSAKeyGenerationParameters(random, SLHDSAParameters.sha2_128f_with_sha256);
            }
            else
            {
                param = new SLHDSAKeyGenerationParameters(random, SLHDSAParameters.sha2_128f);
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: SLHDSAPublicKeyParameters = (pair.getPublic() as SLHDSAPublicKeyParameters)
    let priv: SLHDSAPrivateKeyParameters = (pair.getPrivate() as SLHDSAPrivateKeyParameters)
    return new KeyPair(new BCSLHDSAPublicKey(pub), new BCSLHDSAPrivateKey(priv))
    }

    static public func getNameFromParams(paramSpec: AlgorithmParameterSpec): String {
    if (paramSpec instanceof SLHDSAParameterSpec)        {
            SLHDSAParameterSpec params = (SLHDSAParameterSpec)paramSpec;
            return params.getName() {
    }
    else        {
            return Strings.toUpperCase(SpecUtil.getNameFrom(paramSpec));
        }
    }

}