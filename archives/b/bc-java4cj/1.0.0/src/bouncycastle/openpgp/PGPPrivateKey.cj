// PGPPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPPrivateKey
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGKey
use bouncycastle::bcpg::DSASecretBCPGKey
use bouncycastle::bcpg::ElGamalSecretBCPGKey
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::RSASecretBCPGKey

class to {

    public func getKeyID(): Int64 {
    return keyID
    }

    public func getPublicKeyPacket(): PublicKeyPacket {
    return publicKeyPacket
    }

    public func getPrivateKeyDataPacket(): BCPGKey {
    return privateKeyDataPacket
    }

}