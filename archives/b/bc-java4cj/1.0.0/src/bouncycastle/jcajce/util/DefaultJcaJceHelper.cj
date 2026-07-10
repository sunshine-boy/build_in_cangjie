// DefaultJcaJceHelper.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.DefaultJcaJceHelper
// 模块: bouncycastle::jcajce::util

use javax::crypto::Cipher
use javax::crypto::ExemptionMechanism
use javax::crypto::KeyAgreement
use javax::crypto::KeyGenerator
use javax::crypto::Mac
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKeyFactory
use std::security

class DefaultJcaJceHelper {

    public func createCipher(algorithm: String): Cipher {
    return Cipher(algorithm)
    }

    public func createMac(algorithm: String): Mac {
    return Mac.getInstance(algorithm)
    }

    public func createKeyAgreement(algorithm: String): KeyAgreement {
    return KeyAgreement.getInstance(algorithm)
    }

    public func createAlgorithmParameterGenerator(algorithm: String): AlgorithmParameterGenerator {
    return AlgorithmParameterGenerator.getInstance(algorithm)
    }

    public func createAlgorithmParameters(algorithm: String): AlgorithmParameters {
    return AlgorithmParameters.getInstance(algorithm)
    }

    public func createKeyGenerator(algorithm: String): KeyGenerator {
    return KeyGenerator(algorithm)
    }

    public func createKeyFactory(algorithm: String): KeyFactory {
    return KeyFactory.getInstance(algorithm)
    }

    public func createSecretKeyFactory(algorithm: String): SecretKeyFactory {
    return SecretKeyFactory.getInstance(algorithm)
    }

    public func createKeyPairGenerator(algorithm: String): KeyPairGenerator {
    return KeyPairGenerator.getInstance(algorithm)
    }

    public func createDigest(algorithm: String): MessageDigest {
    return MessageDigest(algorithm)
    }

    public func createMessageDigest(algorithm: String): MessageDigest {
    return MessageDigest(algorithm)
    }

    public func createSignature(algorithm: String): Signature {
    return Signature(algorithm)
    }

    public func createCertificateFactory(algorithm: String): CertificateFactory {
    return CertificateFactory.getInstance(algorithm)
    }

    public func createSecureRandom(algorithm: String): SecureRandom {
    return SecureRandom.getInstance(algorithm)
    }

    public func createKeyStore(type: String): KeyStore {
    return KeyStore.getInstance(type)
    }

}