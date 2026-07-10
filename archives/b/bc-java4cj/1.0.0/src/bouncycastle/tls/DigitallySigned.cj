// DigitallySigned.cj — 自动翻译
// 源: org.bouncycastle.tls.DigitallySigned
// 模块: bouncycastle::tls

use std::io

class DigitallySigned {

    public func getAlgorithm(): SignatureAndHashAlgorithm {
    return algorithm
    }

    public func getSignature(): Array<Int8> {
    return signature
    }

    public func encode(output: OutputStream) {
    if (algorithm != null)        {
            algorithm.encode(output) {
    }
    TlsUtils.writeOpaque16(signature, output)
    }

    static public func parse(context: TlsContext, input: InputStream): DigitallySigned {
    var algorithm: SignatureAndHashAlgorithm? = null
    if (TlsUtils.isTLSv12(context))        {
            algorithm = SignatureAndHashAlgorithm.parse(input);

            if (SignatureAlgorithm.anonymous == algorithm.getSignature())
            {
                throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
        ;
            }
    }
    let signature: Array<Int8> = TlsUtils.readOpaque16(input)
    return DigitallySigned(algorithm, signature)
    }

}