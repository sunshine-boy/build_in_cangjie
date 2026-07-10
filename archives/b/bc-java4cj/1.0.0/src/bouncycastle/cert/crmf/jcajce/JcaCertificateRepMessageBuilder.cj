// JcaCertificateRepMessageBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.JcaCertificateRepMessageBuilder
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::crmf::CertificateRepMessageBuilder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use std::security

class JcaCertificateRepMessageBuilder {

    static public func convert(certificates: X509Certificate...): Array<X509CertificateHolder> {
    let certs: Array<X509CertificateHolder> = Array<X509CertificateHolder>(certificates.size)
    var i = 0
    while (i != certs.size) {
        certs[i] = new JcaX509CertificateHolder(certificates[i])
        i++
    }
    return certs
    }

}