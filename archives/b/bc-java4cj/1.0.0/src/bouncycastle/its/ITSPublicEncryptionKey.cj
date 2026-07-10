// ITSPublicEncryptionKey.cj — 自动翻译
// 源: org.bouncycastle.its.ITSPublicEncryptionKey
// 模块: bouncycastle::its

use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicEncryptionKey
use bouncycastle::oer::its::ieee1609dot2::basetypes::SymmAlgorithm

class ITSPublicEncryptionKey {

    public func toASN1Structure(): PublicEncryptionKey {
    return encryptionKey
    }

}