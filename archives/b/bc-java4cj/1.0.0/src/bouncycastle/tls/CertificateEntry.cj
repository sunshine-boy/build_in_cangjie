// CertificateEntry.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateEntry
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCertificate
use std::collection

class CertificateEntry {

    public func getCertificate(): TlsCertificate {
    return certificate
    }

    public func getExtensions(): Hashtable {
    return extensions
    }

}