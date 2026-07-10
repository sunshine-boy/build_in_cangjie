// JcaAEADSecretKeyEncryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaAEADSecretKeyEncryptorFactory
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::AEADAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PBESecretKeyEncryptorFactory
use std::security

class JcaAEADSecretKeyEncryptorFactory {

    public func setProvider(provider: Provider): JcaAEADSecretKeyEncryptorFactory {
    builder.setProvider(provider)
    return this
    }

    public func build(passphrase: Array<Rune>, pubKeyPacket: PublicKeyPacket): PBESecretKeyEncryptor {
    if (passphrase == null) {
        return null
    }
    return builder.build(passphrase, pubKeyPacket)
    }

}