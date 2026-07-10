// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::ElGamalKeyPairGenerator
use bouncycastle::crypto::generators::ElGamalParametersGenerator
use bouncycastle::crypto::params::ElGamalKeyGenerationParameters
use bouncycastle::crypto::params::ElGamalParameters
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ElGamalParameterSpec
use javax::crypto::spec::DHParameterSpec
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            DHParameterSpec dhParams = BouncyCastleProvider.CONFIGURATION.getDHDefaultParameters(strength);

            if (dhParams != null)
            {
                param = new ElGamalKeyGenerationParameters(random, new ElGamalParameters(dhParams.getP(), dhParams.getG(), dhParams.getL()));
            }
            else
            {
                ElGamalParametersGenerator pGen = new ElGamalParametersGenerator();

                pGen.init(strength, certainty, random);
                param = new ElGamalKeyGenerationParameters(random, pGen.generateParameters());
            }

            engine.init(param) {
        ;
            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: ElGamalPublicKeyParameters = (pair.getPublic() as ElGamalPublicKeyParameters)
    let priv: ElGamalPrivateKeyParameters = (pair.getPrivate() as ElGamalPrivateKeyParameters)
    return new KeyPair(new BCElGamalPublicKey(pub),            new BCElGamalPrivateKey(priv))
    }

}