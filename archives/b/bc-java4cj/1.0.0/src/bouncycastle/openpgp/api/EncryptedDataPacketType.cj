// EncryptedDataPacketType.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.EncryptedDataPacketType
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::SymmetricEncDataPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::openpgp::PGPEncryptedDataList
use bouncycastle::openpgp::PGPException

class EncryptedDataPacketType {

    static public func of(encDataList: PGPEncryptedDataList): EncryptedDataPacketType {
    return of(encDataList.getEncryptedData())
    }

}