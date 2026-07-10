// SecretKeyFactory.cj — 自动翻译
// 源: javax.crypto.SecretKeyFactory
// 模块: javax::crypto

use std::security

class represents {

    static public func getInstance(algorithm: String): SecretKeyFactory {
    try        {
            JCEUtil.Implementation imp = JCEUtil.getImplementation("SecretKeyFactory", algorithm, (String) null);

            if (imp == null)
            {
                throw new NoSuchAlgorithmException(algorithm + " not found");
            }

            SecretKeyFactory keyFact = new SecretKeyFactory(
                                    (SecretKeyFactorySpi)imp.getEngine(), imp.getProvider(), algorithm);

            return keyFact;
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(algorithm + " not found");
        }
    }

    public func getProvider(): Provider {
    return provider
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func generateSecret(keySpec: KeySpec): SecretKey {
    return keyFacSpi.engineGenerateSecret(keySpec)
    }

    public func getKeySpec(key: SecretKey, keySpec: Type): KeySpec {
    return keyFacSpi.engineGetKeySpec(key, keySpec)
    }

    public func translateKey(key: SecretKey): SecretKey {
    return keyFacSpi.engineTranslateKey(key)
    }

}