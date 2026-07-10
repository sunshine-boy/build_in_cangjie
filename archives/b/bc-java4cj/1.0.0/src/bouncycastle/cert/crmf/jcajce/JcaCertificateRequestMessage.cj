// JcaCertificateRequestMessage.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.JcaCertificateRequestMessage
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::asn1::crmf::CertReqMsg
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::cert::crmf::CertificateRequestMessage
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use std::security

class JcaCertificateRequestMessage {

    public func setProvider(providerName: String): JcaCertificateRequestMessage {
    this.helper = new CRMFHelper(new NamedJcaJceHelper(providerName))
    return this
    }

    public func getPublicKey(): PublicKey {
    let subjectPublicKeyInfo: SubjectPublicKeyInfo = getCertTemplate().getPublicKey()
    if (subjectPublicKeyInfo != null)        {
            return helper.toPublicKey(subjectPublicKeyInfo) {
    }
    return null
    }

}