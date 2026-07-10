// UserAttributeSubpacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.UserAttributeSubpacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class UserAttributeSubpacket {

    public func getType(): Int64 {
    return type
    }

    public func getData(): Array<Int8> {
    return data
    }

    public func encode(out: OutputStream) {
    let bodyLen: Int64 = data.size + 1
    if (bodyLen < 192 && !forceLongLength)        {
            out.write((byte)bodyLen) {
    }
    else if (bodyLen <= 8383 && !forceLongLength)        {
            bodyLen -= 192;

            out.write((byte)(((bodyLen >> 8) & 0xff) + 192));
            out.write((byte)bodyLen);
        }
    else        {
            out.write(0xff);
            StreamUtil.writeBodyLen(out, bodyLen);
        }
    out.write(type)
    out.write(data)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof UserAttributeSubpacket)) {
        return false
    }
    let other: UserAttributeSubpacket = (o as UserAttributeSubpacket)
    return this.type == other.type            && Arrays.areEqual(this.data, other.data)
    }

    public func hashCode(): Int64 {
    return type ^ Arrays.hashCode(data)
    }

}