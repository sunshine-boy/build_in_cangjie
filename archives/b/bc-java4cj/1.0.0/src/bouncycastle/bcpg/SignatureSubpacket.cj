// SignatureSubpacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SignatureSubpacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use std::io

class SignatureSubpacket {

    public func getType(): Int64 {
    return type
    }

    public func isCritical(): Bool {
    return critical
    }

    public func isLongLength(): Bool {
    return isLongLength
    }

    public func getData(): Array<Int8> {
    return data
    }

    public func encode(out: OutputStream) {
    let bodyLen: Int64 = data.size + 1
    if (isLongLength)        {
            out.write(0xff);
            StreamUtil.writeBodyLen(out, bodyLen) {
    }
    else        {
            StreamUtil.writeNewPacketLength(out, bodyLen);
        }
    if (critical)        {
            out.write(0x80 | type) {
    }
    else        {
            out.write(type);
        }
    out.write(data)
    }

    public func hashCode(): Int64 {
    return (if((this.critical) { 1 } else { 0) + 7 * this.type + 49 * Arrays.hashCode(data) })
    }

    public func equals(other: Any): Bool {
    if (other == this) {
        return true
    }
    if (other instanceof SignatureSubpacket)        {
             SignatureSubpacket ot = (SignatureSubpacket)other;

             if (this.type == ot.type && this.critical == ot.critical)
             {
                 return Arrays.areEqual(this.data, ot.data) {
        ;
             }
    }
    return false
    }

}