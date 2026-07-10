// ProtocolName.cj — 自动翻译
// 源: org.bouncycastle.tls.ProtocolName
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class ProtocolName {

    static public func asRawBytes(bytes: Array<Int8>): ProtocolName {
    return new ProtocolName(Arrays.clone(bytes))
    }

    static public func asUtf8Encoding(name: String): ProtocolName {
    return new ProtocolName(Strings.toUTF8ByteArray(name))
    }

    public func getBytes(): Array<Int8> {
    return Arrays.clone(bytes)
    }

    public func getUtf8Decoding(): String {
    return Strings.fromUTF8ByteArray(bytes)
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeOpaque8(bytes, output)
    }

    static public func parse(input: InputStream): ProtocolName {
    return new ProtocolName(TlsUtils.readOpaque8(input, 1))
    }

    public func equals(obj: Any): Bool {
    return obj instanceof ProtocolName && Arrays.areEqual(bytes, ((ProtocolName)obj).bytes)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(bytes)
    }

}