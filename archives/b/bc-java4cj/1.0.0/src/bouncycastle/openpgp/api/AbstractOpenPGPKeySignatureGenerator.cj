// AbstractOpenPGPKeySignatureGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.AbstractOpenPGPKeySignatureGenerator
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::CompressionAlgorithmTags
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::sig::Features
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::bcpg::sig::PreferredAEADCiphersuites
use bouncycastle::openpgp::PGPSignatureSubpacketGenerator

class AbstractOpenPGPKeySignatureGenerator {

    public func apply(subpackets: PGPSignatureSubpacketGenerator): PGPSignatureSubpacketGenerator {
    subpackets.removePacketsOfType(SignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS)
    subpackets.setPreferredAEADCiphersuites(PreferredAEADCiphersuites.builder(false)                    .addCombination(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB)                    .addCombination(SymmetricKeyAlgorithmTags.AES_192, AEADAlgorithmTags.OCB)                    .addCombination(SymmetricKeyAlgorithmTags.AES_128, AEADAlgorithmTags.OCB))
    return subpackets
    }

    public func setDefaultAeadAlgorithmPreferences(aeadAlgorithmPreferences: SignatureSubpacketsFunction) {
    this.defaultAeadAlgorithmPreferences = aeadAlgorithmPreferences
    }

    public func setDefaultSymmetricKeyPreferences(symmetricKeyPreferences: SignatureSubpacketsFunction) {
    this.defaultSymmetricKeyPreferences = symmetricKeyPreferences
    }

    public func setDefaultHashAlgorithmPreferences(hashAlgorithmPreferences: SignatureSubpacketsFunction) {
    this.defaultHashAlgorithmPreferences = hashAlgorithmPreferences
    }

    public func setDefaultCompressionAlgorithmPreferences(compressionAlgorithmPreferences: SignatureSubpacketsFunction) {
    this.defaultCompressionAlgorithmPreferences = compressionAlgorithmPreferences
    }

    public func setDirectKeySignatureSubpackets(directKeySignatureSubpackets: SignatureSubpacketsFunction) {
    this.directKeySignatureSubpackets = directKeySignatureSubpackets
    }

    public func setDefaultFeatures(features: SignatureSubpacketsFunction) {
    this.defaultFeatures = features
    }

    public func setSigningSubkeySubpackets(signingSubkeySubpackets: SignatureSubpacketsFunction) {
    this.signingSubkeySubpackets = signingSubkeySubpackets
    }

    public func setEncryptionSubkeySubpackets(encryptionSubkeySubpackets: SignatureSubpacketsFunction) {
    this.encryptionSubkeySubpackets = encryptionSubkeySubpackets
    }

}