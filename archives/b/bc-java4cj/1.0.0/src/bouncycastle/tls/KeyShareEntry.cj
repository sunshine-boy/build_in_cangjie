// KeyShareEntry.cj — 自动翻译
// 源: org.bouncycastle.tls.KeyShareEntry
// 模块: bouncycastle::tls

use std::io

class KeyShareEntry {

    static public func checkKeyExchangeLength(length: Int64): Bool {
    return 0 < length && length < (1 << 16)
    }

    public func getNamedGroup(): Int64 {
    return namedGroup
    }

    public func getKeyExchange(): Array<Int8> {
    return keyExchange
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint16(getNamedGroup(), output)
    TlsUtils.writeOpaque16(getKeyExchange(), output)
    }

    static public func parse(input: InputStream): KeyShareEntry {
    let namedGroup: Int64 = TlsUtils.readUint16(input)
    let keyExchange: Array<Int8> = TlsUtils.readOpaque16(input, 1)
    return KeyShareEntry(namedGroup, keyExchange)
    }

}