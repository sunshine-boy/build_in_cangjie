// CertificateType.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateType
// 模块: bouncycastle::tls

class CertificateType {

    static public func isValid(certificateType: Int16): Bool {
    return certificateType >= X509 && certificateType <= RawPublicKey
    }

}