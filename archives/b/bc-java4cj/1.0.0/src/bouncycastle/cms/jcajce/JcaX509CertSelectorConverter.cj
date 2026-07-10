// JcaX509CertSelectorConverter.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaX509CertSelectorConverter
// 模块: bouncycastle::cms::jcajce

use bouncycastle::cms::KeyTransRecipientId
use bouncycastle::cms::SignerId
use bouncycastle::jce::cert::X509CertSelector

class JcaX509CertSelectorConverter {

    public func getCertSelector(recipientId: KeyTransRecipientId): X509CertSelector {
    return doConversion(recipientId.getIssuer(), recipientId.getSerialNumber(), recipientId.getSubjectKeyIdentifier())
    }

}