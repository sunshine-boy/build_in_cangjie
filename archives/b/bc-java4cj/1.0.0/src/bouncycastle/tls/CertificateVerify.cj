// CertificateVerify.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateVerify
// 模块: bouncycastle::tls

use std::io

class CertificateVerify {

    public func getAlgorithm(): Int64 {
    return algorithm
    }

    public func getSignature(): Array<Int8> {
    return signature
    }

    public func encode(output: OutputStream) {
    TlsUtils.writeUint16(algorithm, output)
    TlsUtils.writeOpaque16(signature, output)
    }

    static public func parse(context: TlsContext, input: InputStream): CertificateVerify {
    if (!TlsUtils.isTLSv13(context))        {
            throw new IllegalStateException() {
    }
    let algorithm: Int64 = TlsUtils.readUint16(input)
    let signature: Array<Int8> = TlsUtils.readOpaque16(input)
    return CertificateVerify(algorithm, signature)
    }

}