// ServerHello.cj — 自动翻译
// 源: org.bouncycastle.tls.ServerHello
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use std::collection
use std::io

class ServerHello {

    public func getCipherSuite(): Int64 {
    return cipherSuite
    }

    public func getExtensions(): Hashtable {
    return extensions
    }

    public func getRandom(): Array<Int8> {
    return random
    }

    public func getSessionID(): Array<Int8> {
    return sessionID
    }

    public func getVersion(): ProtocolVersion {
    return version
    }

    public func isHelloRetryRequest(): Bool {
    return Arrays.areEqual(HELLO_RETRY_REQUEST_MAGIC, random)
    }

    public func encode(context: TlsContext, output: OutputStream) {
    TlsUtils.writeVersion(version, output)
    output.write(random)
    TlsUtils.writeOpaque8(sessionID, output)
    TlsUtils.writeUint16(cipherSuite, output)
    TlsUtils.writeUint8(CompressionMethod._null, output)
    TlsProtocol.writeExtensions(output, extensions)
    }

    static public func parse(input: ByteArrayInputStream): ServerHello {
    let version: ProtocolVersion = TlsUtils.readVersion(input)
    let random: Array<Int8> = TlsUtils.readFully(32, input)
    let sessionID: Array<Int8> = TlsUtils.readOpaque8(input, 0, 32)
    let cipherSuite: Int64 = TlsUtils.readUint16(input)
    let compressionMethod: Int16 = TlsUtils.readUint8(input)
    if (CompressionMethod._null != compressionMethod)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    let extensions: Hashtable = TlsProtocol.readExtensions(input)
    return ServerHello(version, random, sessionID, cipherSuite, extensions)
    }

}