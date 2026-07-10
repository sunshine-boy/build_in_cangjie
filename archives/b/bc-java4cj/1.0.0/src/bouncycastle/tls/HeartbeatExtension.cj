// HeartbeatExtension.cj — 自动翻译
// 源: org.bouncycastle.tls.HeartbeatExtension
// 模块: bouncycastle::tls

use std::io

class HeartbeatExtension {

    public func getMode(): Int16 {
    return mode
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint8(mode, output)
    }

    static public func parse(input: InputStream): HeartbeatExtension {
    let mode: Int16 = TlsUtils.readUint8(input)
    if (!HeartbeatMode.isValid(mode))        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return HeartbeatExtension(mode)
    }

}