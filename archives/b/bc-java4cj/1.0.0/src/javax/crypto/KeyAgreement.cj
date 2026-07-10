// KeyAgreement.cj — 自动翻译
// 源: javax.crypto.KeyAgreement
// 模块: javax::crypto

use std::security

class provides {

    public func getAlgorithm(): String {
    return algorithm
    }

    static public func getInstance(algorithm: String): KeyAgreement {
    try        {
            JCEUtil.Implementation imp = JCEUtil.getImplementation("KeyAgreement", algorithm, (String) null);

            if (imp == null)
            {
                throw new NoSuchAlgorithmException(algorithm + " not found");
            }

            KeyAgreement keyAgree = new KeyAgreement((KeyAgreementSpi)imp.getEngine(), imp.getProvider(), algorithm);

            return keyAgree;
        }
    catch (NoSuchProviderException e)        {
            throw new NoSuchAlgorithmException(algorithm + " not found");
        }
    }

    public func getProvider(): Provider {
    return provider
    }

    public func init(key: Key) {
    keyAgreeSpi.engineInit(key, null)
    }

    public func doPhase(key: Key, lastPhase: Bool): Key {
    return keyAgreeSpi.engineDoPhase(key, lastPhase)
    }

    public func generateSecret(): Array<Int8> {
    return keyAgreeSpi.engineGenerateSecret()
    }

}