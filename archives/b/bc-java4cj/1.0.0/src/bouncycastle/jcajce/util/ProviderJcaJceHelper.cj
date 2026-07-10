// ProviderJcaJceHelper.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.ProviderJcaJceHelper
// 模块: bouncycastle::jcajce::util

use javax::crypto::Cipher
use javax::crypto::ExemptionMechanism
use javax::crypto::KeyAgreement
use javax::crypto::KeyGenerator
use javax::crypto::Mac
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKeyFactory
use std::security

class ProviderJcaJceHelper {

    public func createCipher(algorithm: String): Cipher {
    return Cipher(algorithm, provider.name)
    }

    public func createMac(algorithm: String): Mac {
    return Mac.getInstance(algorithm, provider.name)
    }

    public func createKeyAgreement(algorithm: String): KeyAgreement {
    return KeyAgreement.getInstance(algorithm, provider.name)
    }

    public func createAlgorithmParameterGenerator(algorithm: String): AlgorithmParameterGenerator {
    return AlgorithmParameterGenerator.getInstance(algorithm, provider.name)
    }

    public func createAlgorithmParameters(algorithm: String): AlgorithmParameters {
    return AlgorithmParameters.getInstance(algorithm, provider.name)
    }

    public func createKeyGenerator(algorithm: String): KeyGenerator {
    return KeyGenerator(algorithm, provider.name)
    }

    public func createKeyFactory(algorithm: String): KeyFactory {
    return KeyFactory.getInstance(algorithm, provider.name)
    }

    public func createSecretKeyFactory(algorithm: String): SecretKeyFactory {
    return SecretKeyFactory.getInstance(algorithm, provider.name)
    }

    public func createKeyPairGenerator(algorithm: String): KeyPairGenerator {
    return KeyPairGenerator.getInstance(algorithm, provider.name)
    }

    public func createDigest(algorithm: String): MessageDigest {
    return MessageDigest(algorithm, provider.name)
    }

    public func createMessageDigest(algorithm: String): MessageDigest {
    return MessageDigest(algorithm, provider.name)
    }

    public func createSignature(algorithm: String): Signature {
    return Signature(algorithm, provider.name)
    }

    public func createCertificateFactory(algorithm: String): CertificateFactory {
    return CertificateFactory.getInstance(algorithm, provider.name)
    }

    public func createSecureRandom(algorithm: String): SecureRandom {
    return SecureRandom.getInstance(algorithm, provider.name)
    }

    public func createKeyStore(type: String): KeyStore {
    return KeyStore.getInstance(type, provider.name)
    }

}