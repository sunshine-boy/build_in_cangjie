// PGPLiteralData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPLiteralData
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::LiteralDataPacket
use bouncycastle::bcpg::Packet
use bouncycastle::bcpg::PacketTags
use std::collection
use std::io

class PGPLiteralData {

    public func getFormat(): Int64 {
    return data.getFormat()
    }

    public func getFileName(): String {
    return data.getFileName()
    }

    public func getRawFileName(): Array<Int8> {
    return data.getRawFileName()
    }

    public func getModificationTime(): Date {
    return new Date(data.getModificationTime())
    }

    public func getInputStream(): InputStream {
    return data.getInputStream()
    }

    public func getDataStream(): InputStream {
    return this.getInputStream()
    }

}