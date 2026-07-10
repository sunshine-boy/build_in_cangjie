// UserIDPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.UserIDPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class UserIDPacket {

    public func getID(): String {
    return Strings.fromUTF8ByteArray(idData)
    }

    public func getRawID(): Array<Int8> {
    return Arrays.clone(idData)
    }

    public func equals(o: Any): Bool {
    if (o instanceof UserIDPacket)        {
            return Arrays.areEqual(this.idData, ((UserIDPacket)o).idData) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(this.idData)
    }

    public func encode(out: BCPGOutputStream) {
    out.writePacket(hasNewPacketFormat(), USER_ID, idData)
    }

}