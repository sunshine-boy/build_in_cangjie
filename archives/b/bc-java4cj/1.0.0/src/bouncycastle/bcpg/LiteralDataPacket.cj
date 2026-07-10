// LiteralDataPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.LiteralDataPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class LiteralDataPacket {

    public func getFormat(): Int64 {
    return format
    }

    public func getModificationTime(): Int64 {
    return modDate
    }

    public func getFileName(): String {
    return Strings.fromUTF8ByteArray(fileName)
    }

    public func getRawFileName(): Array<Int8> {
    return Arrays.clone(fileName)
    }

}