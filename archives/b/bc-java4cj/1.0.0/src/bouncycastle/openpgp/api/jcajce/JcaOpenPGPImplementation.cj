// JcaOpenPGPImplementation.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.jcajce.JcaOpenPGPImplementation
// 模块: bouncycastle::openpgp::api::jcajce

use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::api::OpenPGPImplementation
use bouncycastle::openpgp::jcajce::JcaPGPObjectFactory
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PBEDataDecryptorFactory
use bouncycastle::openpgp::operator::PBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilderProvider
use bouncycastle::openpgp::operator::PBESecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPContentSignerBuilderProvider
use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use bouncycastle::openpgp::operator::PGPKeyPairGeneratorProvider
use bouncycastle::openpgp::operator::PublicKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::PublicKeyKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::SessionKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::jcajce::JcaAEADSecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::jcajce::JcaCFBSecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::jcajce::JcaKeyFingerprintCalculator
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentSignerBuilderProvider
use bouncycastle::openpgp::operator::jcajce::JcaPGPContentVerifierBuilderProvider
use bouncycastle::openpgp::operator::jcajce::JcaPGPDigestCalculatorProviderBuilder
use bouncycastle::openpgp::operator::jcajce::JcaPGPKeyPairGeneratorProvider
use bouncycastle::openpgp::operator::jcajce::JcePBEDataDecryptorFactoryBuilder
use bouncycastle::openpgp::operator::jcajce::JcePBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::jcajce::JcePBESecretKeyDecryptorBuilderProvider
use bouncycastle::openpgp::operator::jcajce::JcePGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::jcajce::JcePublicKeyDataDecryptorFactoryBuilder
use bouncycastle::openpgp::operator::jcajce::JcePublicKeyKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::jcajce::JceSessionKeyDataDecryptorFactoryBuilder
use std::io
use std::security

class JcaOpenPGPImplementation {

    public func pgpObjectFactory(packetInputStream: InputStream): PGPObjectFactory {
    return new JcaPGPObjectFactory(packetInputStream)                .setThrowForUnknownCriticalPackets(true)
    }

    public func pgpContentVerifierBuilderProvider(): PGPContentVerifierBuilderProvider {
    let p: JcaPGPContentVerifierBuilderProvider = JcaPGPContentVerifierBuilderProvider()
    p.setProvider(provider)
    return p
    }

    public func pbeSecretKeyDecryptorBuilderProvider(): PBESecretKeyDecryptorBuilderProvider {
    let dp: JcaPGPDigestCalculatorProviderBuilder = JcaPGPDigestCalculatorProviderBuilder()
    dp.setProvider(provider)
    let p: JcePBESecretKeyDecryptorBuilderProvider = new JcePBESecretKeyDecryptorBuilderProvider(dp)                .setProvider(provider)
    return p
    }

    public func pgpDataEncryptorBuilder(symmetricKeyAlgorithm: Int64): PGPDataEncryptorBuilder {
    let b: JcePGPDataEncryptorBuilder = JcePGPDataEncryptorBuilder(symmetricKeyAlgorithm)
    b.setProvider(provider)
    b.setSecureRandom(secureRandom)
    return b
    }

    public func publicKeyKeyEncryptionMethodGenerator(encryptionSubkey: PGPPublicKey): PublicKeyKeyEncryptionMethodGenerator {
    let g: JcePublicKeyKeyEncryptionMethodGenerator = JcePublicKeyKeyEncryptionMethodGenerator(encryptionSubkey)
    g.setProvider(provider)
    g.setSecureRandom(secureRandom)
    return g
    }

    public func pbeKeyEncryptionMethodGenerator(messagePassphrase: Array<Rune>): PBEKeyEncryptionMethodGenerator {
    let g: JcePBEKeyEncryptionMethodGenerator = JcePBEKeyEncryptionMethodGenerator(messagePassphrase)
    g.setProvider(provider)
    g.setSecureRandom(secureRandom)
    return g
    }

    public func pgpContentSignerBuilder(publicKeyAlgorithm: Int64, hashAlgorithm: Int64): PGPContentSignerBuilder {
    let b: JcaPGPContentSignerBuilder = JcaPGPContentSignerBuilder(publicKeyAlgorithm, hashAlgorithm)
    b.setProvider(provider)
    b.setDigestProvider(provider)
    b.setSecureRandom(secureRandom)
    return b
    }

    public func pbeDataDecryptorFactory(messagePassphrase: Array<Rune>): PBEDataDecryptorFactory {
    return new JcePBEDataDecryptorFactoryBuilder(pgpDigestCalculatorProvider())                .setProvider(provider)                .build(messagePassphrase)
    }

    public func sessionKeyDataDecryptorFactory(sessionKey: PGPSessionKey): SessionKeyDataDecryptorFactory {
    return new JceSessionKeyDataDecryptorFactoryBuilder()                .setProvider(provider)                .build(sessionKey)
    }

    public func publicKeyDataDecryptorFactory(decryptionKey: PGPPrivateKey): PublicKeyDataDecryptorFactory {
    return new JcePublicKeyDataDecryptorFactoryBuilder()                .setProvider(provider)                .setContentProvider(provider)                .build(decryptionKey)
    }

    public func pgpDigestCalculatorProvider(): PGPDigestCalculatorProvider {
    return new JcaPGPDigestCalculatorProviderBuilder()                .setProvider(provider)                .build()
    }

    public func pgpKeyPairGeneratorProvider(): PGPKeyPairGeneratorProvider {
    return new JcaPGPKeyPairGeneratorProvider()                .setProvider(provider)                .setSecureRandom(secureRandom)
    }

    public func pgpContentSignerBuilderProvider(hashAlgorithmId: Int64): PGPContentSignerBuilderProvider {
    return new JcaPGPContentSignerBuilderProvider(hashAlgorithmId)                .setSecurityProvider(provider)                .setDigestProvider(provider)                .setSecureRandom(secureRandom)
    }

    public func keyFingerPrintCalculator(): KeyFingerPrintCalculator {
    return new JcaKeyFingerprintCalculator()                .setProvider(provider)
    }

    public func pbeSecretKeyEncryptorFactory(aead: Bool): PBESecretKeyEncryptorFactory {
    if (aead)        {
            return new JcaAEADSecretKeyEncryptorFactory()
                    .setProvider(provider) {
    }
    else        {
            return new JcaCFBSecretKeyEncryptorFactory(SymmetricKeyAlgorithmTags.AES_128, 0x60)
                    .setProvider(provider);
        }
    }

}