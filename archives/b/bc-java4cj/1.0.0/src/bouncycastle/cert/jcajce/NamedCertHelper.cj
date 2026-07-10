// NamedCertHelper.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.NamedCertHelper
// 模块: bouncycastle::cert::jcajce

use std::security

class NamedCertHelper {

    public func createCertificateFactory(type: String): CertificateFactory {
    return CertificateFactory.getInstance(type, providerName)
    }

}