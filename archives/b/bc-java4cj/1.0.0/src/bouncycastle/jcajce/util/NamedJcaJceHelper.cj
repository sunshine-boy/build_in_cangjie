// NamedJcaJceHelper.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.NamedJcaJceHelper
// 模块: bouncycastle::jcajce::util

use javax::crypto::Cipher
use javax::crypto::ExemptionMechanism
use javax::crypto::KeyAgreement
use javax::crypto::KeyGenerator
use javax::crypto::Mac
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKeyFactory
use std::security

class NamedJcaJceHelper {

    public func createCipher(algorithm: String): Cipher {
    return Cipher(algorithm, providerName)
    }

    public func createMac(algorithm: String): Mac {
    return Mac.getInstance(algorithm, providerName)
    }

    public func createKeyAgreement(algorithm: String): KeyAgreement {
    return KeyAgreement.getInstance(algorithm, providerName)
    }

    public func createAlgorithmParameterGenerator(algorithm: String): AlgorithmParameterGenerator {
    return AlgorithmParameterGenerator.getInstance(algorithm, providerName)
    }

    public func createAlgorithmParameters(algorithm: String): AlgorithmParameters {
    return AlgorithmParameters.getInstance(algorithm, providerName)
    }

    public func createKeyGenerator(algorithm: String): KeyGenerator {
    return KeyGenerator(algorithm, providerName)
    }

    public func createKeyFactory(algorithm: String): KeyFactory {
    return KeyFactory.getInstance(algorithm, providerName)
    }

    public func createSecretKeyFactory(algorithm: String): SecretKeyFactory {
    return SecretKeyFactory.getInstance(algorithm, providerName)
    }

    public func createKeyPairGenerator(algorithm: String): KeyPairGenerator {
    return KeyPairGenerator.getInstance(algorithm, providerName)
    }

    public func createDigest(algorithm: String): MessageDigest {
    return MessageDigest(algorithm, providerName)
    }

    public func createMessageDigest(algorithm: String): MessageDigest {
    return MessageDigest(algorithm, providerName)
    }

    public func createSignature(algorithm: String): Signature {
    return Signature(algorithm, providerName)
    }

    public func createCertificateFactory(algorithm: String): CertificateFactory {
    return CertificateFactory.getInstance(algorithm, providerName)
    }

    public func createSecureRandom(algorithm: String): SecureRandom {
    return SecureRandom.getInstance(algorithm, providerName)
    }

    public func createKeyStore(type: String): KeyStore {
    return KeyStore.getInstance(type, providerName)
    }

}