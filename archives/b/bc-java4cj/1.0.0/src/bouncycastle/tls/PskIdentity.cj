// PskIdentity.cj — 自动翻译
// 源: org.bouncycastle.tls.PskIdentity
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use std::io

class PskIdentity {

    public func getEncodedLength(): Int64 {
    return 6 + identity.size
    }

    public func getIdentity(): Array<Int8> {
    return identity
    }

    public func getObfuscatedTicketAge(): Int64 {
    return obfuscatedTicketAge
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeOpaque16(identity, output)
    TlsUtils.writeUint32(obfuscatedTicketAge, output)
    }

    static public func parse(input: InputStream): PskIdentity {
    let identity: Array<Int8> = TlsUtils.readOpaque16(input, 1)
    let obfuscatedTicketAge: Int64 = TlsUtils.readUint32(input)
    return PskIdentity(identity, obfuscatedTicketAge)
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof PskIdentity)) {
        return false
    }
    let that: PskIdentity = (obj as PskIdentity)
    return this.obfuscatedTicketAge == that.obfuscatedTicketAge            && Arrays.constantTimeAreEqual(this.identity, that.identity)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(identity) ^ (int)obfuscatedTicketAge ^ (int)(obfuscatedTicketAge >>> 32)
    }

}