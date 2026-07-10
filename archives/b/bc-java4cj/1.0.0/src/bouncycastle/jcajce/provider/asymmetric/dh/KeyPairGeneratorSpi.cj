// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::generators::DHBasicKeyPairGenerator
use bouncycastle::crypto::generators::DHParametersGenerator
use bouncycastle::crypto::params::DHKeyGenerationParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::PrimeCertaintyCalculator
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Integers
use javax::crypto::spec::DHParameterSpec
use std::collection
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    this.strength = strength
    this.random = random
    this.initialised = false
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            Integer paramStrength = strength;

            if (params.containsKey(paramStrength))
            {
                param = (DHKeyGenerationParameters)params[paramStrength];
            }
            else
            {
                DHParameterSpec dhParams = BouncyCastleProvider.CONFIGURATION.getDHDefaultParameters(strength);

                if (dhParams != null)
                {
                    param = new DHKeyGenerationParameters(random, new DHParameters(dhParams.getP(), dhParams.getG(), null, dhParams.getL()));
                }
                else
                {
                    synchronized (lock)
                    {
                        // we do the check again in case we were blocked by a generator for
                        // our key size.
                        if (params.containsKey(paramStrength))
                        {
                            param = (DHKeyGenerationParameters)params[paramStrength];
                        }
                        else
                        {

                            DHParametersGenerator pGen = new DHParametersGenerator();

                            pGen.init(strength, PrimeCertaintyCalculator.getDefaultCertainty(strength), random);

                            param = new DHKeyGenerationParameters(random, pGen.generateParameters());

                            params.put(paramStrength, param);
                        }
                    }
                }
            }

            engine.init(param) {
        ;

            initialised = true
    }
    let pair: AsymmetricCipherKeyPair = engine.generateKeyPair()
    let pub: DHPublicKeyParameters = (pair.getPublic() as DHPublicKeyParameters)
    let priv: DHPrivateKeyParameters = (pair.getPrivate() as DHPrivateKeyParameters)
    return new KeyPair(new BCDHPublicKey(pub), new BCDHPrivateKey(priv))
    }

}