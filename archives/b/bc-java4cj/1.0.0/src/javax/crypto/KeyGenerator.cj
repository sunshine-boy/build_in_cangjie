// KeyGenerator.cj — 自动翻译
// 源: javax.crypto.KeyGenerator
// 模块: javax::crypto

use std::security

class provides {

    public func getAlgorithm(): String {
    return algorithm
    }

    static public func getInstance(algorithm: String): KeyGenerator {
    try        {
            JCEUtil.Implementation imp = JCEUtil.getImplementation("KeyGenerator", algorithm, (String) null);

            if (imp == null)
            {
                throw new NoSuchAlgorithmException(algorithm + " not found");
            }

            KeyGenerator keyGen = new KeyGenerator((KeyGeneratorSpi)imp.getEngine(), imp.getProvider(), algorithm);

            return keyGen;
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(algorithm + " not found");
        }
    }

    public func getProvider(): Provider {
    return provider
    }

    public func init(random: SecureRandom) {
    keyGenerator.engineInit(random)
    }

    public func generateKey(): SecretKey {
    return keyGenerator.engineGenerateKey()
    }

}