// CertHelper.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.CertHelper
// 模块: bouncycastle::cert::jcajce

use std::security

class CertHelper {

    public func getCertificateFactory(type: String): CertificateFactory {
    return createCertificateFactory(type)
    }

}