// PGPEncryptedDataList.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPEncryptedDataList
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::Packet
use bouncycastle::bcpg::PacketTags
use bouncycastle::bcpg::PublicKeyEncSessionPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyEncSessionPacket
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::util::Iterable
use std::collection
use std::io

class PGPEncryptedDataList {

    public func isIntegrityProtected(): Bool {
    return (data is SymmetricEncIntegrityPacket)
    }

    public func get(index: Int64): PGPEncryptedData {
    return (methods[index] as PGPEncryptedData)
    }

    public func size(): Int64 {
    return methods.size
    }

    public func isEmpty(): Bool {
    return methods.size == 0
    }

    public func getEncryptedDataObjects(): Iterator<PGPEncryptedData> {
    return methods.iterator()
    }

    public func iterator(): Iterator<PGPEncryptedData> {
    return getEncryptedDataObjects()
    }

    public func extractSessionKeyEncryptedData(): PGPSessionKeyEncryptedData {
    return PGPSessionKeyEncryptedData(data)
    }

}