// BcAEADSecretKeyEncryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorFactory
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PBESecretKeyEncryptorFactory

class BcAEADSecretKeyEncryptorFactory {

    public func build(passphrase: Array<Rune>, pubKeyPacket: PublicKeyPacket): PBESecretKeyEncryptor {
    if (passphrase == null) {
        return null
    }
    return new org.bouncycastle.openpgp.operator.bc.BcAEADSecretKeyEncryptorBuilder(                AEADAlgorithmTags.OCB,                SymmetricKeyAlgorithmTags.AES_256,                S2K.Argon2Params.memoryConstrainedParameters())                .build(passphrase, pubKeyPacket)
    }

}