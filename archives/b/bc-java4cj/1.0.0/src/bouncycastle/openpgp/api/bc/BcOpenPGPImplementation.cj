// BcOpenPGPImplementation.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation
// 模块: bouncycastle::openpgp::api::bc

use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::api::OpenPGPImplementation
use bouncycastle::openpgp::bc::BcPGPObjectFactory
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
use bouncycastle::openpgp::operator::bc::BcAEADSecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::bc::BcCFBSecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::bc::BcKeyFingerprintCalculator
use bouncycastle::openpgp::operator::bc::BcPBEDataDecryptorFactory
use bouncycastle::openpgp::operator::bc::BcPBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::bc::BcPBESecretKeyDecryptorBuilderProvider
use bouncycastle::openpgp::operator::bc::BcPGPContentSignerBuilder
use bouncycastle::openpgp::operator::bc::BcPGPContentSignerBuilderProvider
use bouncycastle::openpgp::operator::bc::BcPGPContentVerifierBuilderProvider
use bouncycastle::openpgp::operator::bc::BcPGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::bc::BcPGPDigestCalculatorProvider
use bouncycastle::openpgp::operator::bc::BcPGPKeyPairGeneratorProvider
use bouncycastle::openpgp::operator::bc::BcPublicKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::bc::BcPublicKeyKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::bc::BcSessionKeyDataDecryptorFactory
use std::io

class BcOpenPGPImplementation {

    public func pgpObjectFactory(packetInputStream: InputStream): PGPObjectFactory {
    return new BcPGPObjectFactory(packetInputStream)                .setThrowForUnknownCriticalPackets(true)
    }

    public func pgpContentVerifierBuilderProvider(): PGPContentVerifierBuilderProvider {
    return BcPGPContentVerifierBuilderProvider()
    }

    public func pbeSecretKeyDecryptorBuilderProvider(): PBESecretKeyDecryptorBuilderProvider {
    return BcPBESecretKeyDecryptorBuilderProvider()
    }

    public func pgpDataEncryptorBuilder(symmetricKeyAlgorithm: Int64): PGPDataEncryptorBuilder {
    return BcPGPDataEncryptorBuilder(symmetricKeyAlgorithm)
    }

    public func publicKeyKeyEncryptionMethodGenerator(encryptionSubkey: PGPPublicKey): PublicKeyKeyEncryptionMethodGenerator {
    return BcPublicKeyKeyEncryptionMethodGenerator(encryptionSubkey)
    }

    public func pbeKeyEncryptionMethodGenerator(messagePassphrase: Array<Rune>): PBEKeyEncryptionMethodGenerator {
    return BcPBEKeyEncryptionMethodGenerator(messagePassphrase)
    }

    public func pgpContentSignerBuilder(publicKeyAlgorithm: Int64, hashAlgorithm: Int64): PGPContentSignerBuilder {
    return BcPGPContentSignerBuilder(publicKeyAlgorithm, hashAlgorithm)
    }

    public func pbeDataDecryptorFactory(messagePassphrase: Array<Rune>): PBEDataDecryptorFactory {
    return new BcPBEDataDecryptorFactory(messagePassphrase, pgpDigestCalculatorProvider())
    }

    public func sessionKeyDataDecryptorFactory(sessionKey: PGPSessionKey): SessionKeyDataDecryptorFactory {
    return BcSessionKeyDataDecryptorFactory(sessionKey)
    }

    public func publicKeyDataDecryptorFactory(decryptionKey: PGPPrivateKey): PublicKeyDataDecryptorFactory {
    return BcPublicKeyDataDecryptorFactory(decryptionKey)
    }

    public func pgpDigestCalculatorProvider(): PGPDigestCalculatorProvider {
    return BcPGPDigestCalculatorProvider()
    }

    public func pgpKeyPairGeneratorProvider(): PGPKeyPairGeneratorProvider {
    return BcPGPKeyPairGeneratorProvider()
    }

    public func pgpContentSignerBuilderProvider(hashAlgorithmId: Int64): PGPContentSignerBuilderProvider {
    return BcPGPContentSignerBuilderProvider(hashAlgorithmId)
    }

    public func keyFingerPrintCalculator(): KeyFingerPrintCalculator {
    return BcKeyFingerprintCalculator()
    }

    public func pbeSecretKeyEncryptorFactory(aead: Bool): PBESecretKeyEncryptorFactory {
    return pbeSecretKeyEncryptorFactory(aead, SymmetricKeyAlgorithmTags.AES_128, 0x60)
    }

}