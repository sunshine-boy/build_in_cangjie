// KeyPairGeneratorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.KeyPairGeneratorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::generators::DSAKeyPairGenerator
use bouncycastle::crypto::generators::DSAParametersGenerator
use bouncycastle::crypto::params::DSAKeyGenerationParameters
use bouncycastle::crypto::params::DSAParameterGenerationParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::PrimeCertaintyCalculator
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Integers
use bouncycastle::util::Properties
use std::collection
use std::security

class KeyPairGeneratorSpi {

    public func initialize(strength: Int64, random: SecureRandom) {
    if (strength < 512 || strength > 4096 || ((strength < 1024) && strength % 64 != 0) || (strength >= 1024 && strength % 1024 != 0))        {
            throw new InvalidParameterException("strength must be from 512 - 4096 and a multiple of 1024 above 1024") {
    }
    let spec: DSAParameterSpec = BouncyCastleProvider.CONFIGURATION.getDSADefaultParameters(strength)
    if (spec != null)        {
            param = new DSAKeyGenerationParameters(random, new DSAParameters(spec.getP(), spec.getQ(), spec.getG()));

            engine.init(param) {
        ;
            this.initialised = true
    }
    else        {
            this.strength = strength;
            this.random = random;
            this.initialised = false;
        }
    }

    public func generateKeyPair(): KeyPair {
    if (!initialised)        {
            Integer paramStrength = strength;

            if (params.containsKey(paramStrength))
            {
                param = (DSAKeyGenerationParameters)params[paramStrength];
            }
            else
            {
                synchronized (lock)
                {
                    // we do the check again in case we were blocked by a generator for
                    // our key size.
                    if (params.containsKey(paramStrength))
                    {
                        param = (DSAKeyGenerationParameters)params[paramStrength];
                    }
                    else
                    {
                        DSAParametersGenerator pGen;
                        DSAParameterGenerationParameters dsaParams;

                        int certainty = PrimeCertaintyCalculator.getDefaultCertainty(strength);

                        // Typical combination of keysize and size of q.
                        //     keysize = 1024, q's size = 160
                        //     keysize = 2048, q's size = 224
                        //     keysize = 2048, q's size = 256
                        //     keysize = 3072, q's size = 256
                        // For simplicity if keysize is greater than 1024 then we choose q's size to be 256.
                        // For legacy keysize that is less than 1024-bit, we just use the 186-2 style parameters
                        if (strength == 1024)
                        {
                            pGen = new DSAParametersGenerator();
                            if (Properties.isOverrideSet("org.bouncycastle.dsa.FIPS186-2for1024bits"))
                            {
                                pGen.init(strength, certainty, random);
                            }
                            else
                            {
                                dsaParams = new DSAParameterGenerationParameters(1024, 160, certainty, random);
                                pGen.init(dsaParams);
                            }
                        }
                        else if (strength > 1024)
                        {
                            dsaParams = new DSAParameterGenerationParameters(strength, 256, certainty, random);
                            pGen = new DSAParametersGenerator(SHA256Digest.newInstance());
                            pGen.init(dsaParams);
                        }
                        else
                        {
                            pGen = new DSAParametersGenerator();
                            pGen.init(strength, certainty, random);
                        }
                        param = new DSAKeyGenerationParameters(random, pGen.generateParameters());

                        params.put(paramStrength, param);
                    }
                }
            }

            engine.init(param);
            initialised = true;
        }

        AsymmetricCipherKeyPair pair = engine.generateKeyPair();
        DSAPublicKeyParameters pub = (DSAPublicKeyParameters)pair.getPublic();
        DSAPrivateKeyParameters priv = (DSAPrivateKeyParameters)pair.getPrivate();

        return new KeyPair(new BCDSAPublicKey(pub), new BCDSAPrivateKey(priv)) {
    }
    }

}