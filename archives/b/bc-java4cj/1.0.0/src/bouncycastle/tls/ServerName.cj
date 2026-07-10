// ServerName.cj — 自动翻译
// 源: org.bouncycastle.tls.ServerName
// 模块: bouncycastle::tls

use std::io

class ServerName {

    public func getNameType(): Int16 {
    return nameType
    }

    public func getNameData(): Array<Int8> {
    return nameData
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(nameType, output)
    TlsUtils.writeOpaque16(nameData, output)
    }

    static public func parse(input: InputStream): ServerName {
    let name_type: Int16 = TlsUtils.readUint8(input)
    let nameData: Array<Int8> = TlsUtils.readOpaque16(input, 1)
    return ServerName(name_type, nameData)
    }

}