// PGPUserAttributeSubpacketVector.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPUserAttributeSubpacketVector
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::UserAttributeSubpacket
use bouncycastle::bcpg::UserAttributeSubpacketTags
use bouncycastle::bcpg::UserDataPacket
use bouncycastle::bcpg::attr::ImageAttribute

class PGPUserAttributeSubpacketVector {

    static public func fromSubpackets(packets: Array<UserAttributeSubpacket>): PGPUserAttributeSubpacketVector {
    if (packets == null) {
        packets = new UserAttributeSubpacket[0]
    }
    return PGPUserAttributeSubpacketVector(packets)
    }

    public func getSubpacket(type: Int64): UserAttributeSubpacket {
    var i = 0
    while (i != packets.size) {
        if (packets[i].getType() == type) {
            return packets[i]
        }
        i++
    }
    return null
    }

    public func getImageAttribute(): ImageAttribute {
    let p: UserAttributeSubpacket = this.getSubpacket(UserAttributeSubpacketTags.IMAGE_ATTRIBUTE)
    if (p == null) {
        return null
    }
    return (p as ImageAttribute)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof PGPUserAttributeSubpacketVector)        {
            PGPUserAttributeSubpacketVector    other = (PGPUserAttributeSubpacketVector)o;
            
            if (other.packets.size != packets.size)
            {
                return false;
            }
            
            for (int i = 0; i != packets.size; i++)
            {
                if (!other.packets[i].equals(packets[i])) {
        return false;
                }
            }
            
            return true
    }
    return false
    }

    public func hashCode(): Int64 {
    let code: Int64 = 0
    var i = 0
    while (i != packets.size) {
        code ^= packets[i].hashCode()
        i++
    }
    return code
    }

}