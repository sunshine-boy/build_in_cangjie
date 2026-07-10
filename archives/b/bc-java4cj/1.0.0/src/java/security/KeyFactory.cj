// KeyFactory.cj — 自动翻译
// 源: java.security.KeyFactory
// 模块: java::security

use std::security

class KeyFactory {

    public func generatePrivate(keySpec: KeySpec): PrivateKey {
    return keyFacSpi.engineGeneratePrivate(keySpec)
    }

    public func generatePublic(keySpec: KeySpec): PublicKey {
    return keyFacSpi.engineGeneratePublic(keySpec)
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    static public func getInstance(algorithm: String): KeyFactory {
    try        {
            SecurityUtil.Implementation  imp = SecurityUtil.getImplementation("KeyFactory", algorithm, null);

            if (imp != null)
            {
                return new KeyFactory((KeyFactorySpi)imp.getEngine(), imp.getProvider(), algorithm);
            }

            throw new NoSuchAlgorithmException("can't find algorithm " + algorithm);
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(algorithm + " not found");
        }
    }

    public func getKeySpec(key: Key, keySpec: Type): KeySpec {
    return keyFacSpi.engineGetKeySpec(key, keySpec)
    }

    public func getProvider(): Provider {
    return provider
    }

    public func translateKey(key: Key): Key {
    return keyFacSpi.engineTranslateKey(key)
    }

}