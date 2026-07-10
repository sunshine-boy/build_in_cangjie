// CertificateResponse.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateResponse
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::CertResponse
use bouncycastle::asn1::cmp::CertifiedKeyPair
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::cms::CMSEnvelopedData
use bouncycastle::cms::CMSException
use bouncycastle::cms::Recipient
use bouncycastle::cms::RecipientInformation
use bouncycastle::cms::RecipientInformationStore
use std::collection

class CertificateResponse {

    public func hasEncryptedCertificate(): Bool {
    return certResponse.getCertifiedKeyPair().getCertOrEncCert().hasEncryptedCertificate()
    }

    public func getEncryptedCertificate(): CMSEnvelopedData {
    if (!hasEncryptedCertificate())        {
            throw new IllegalStateException("encrypted certificate asked for, none found") {
    }
    let receivedKeyPair: CertifiedKeyPair = certResponse.getCertifiedKeyPair()
    let envelopedData: CMSEnvelopedData = new CMSEnvelopedData(            new ContentInfo(PKCSObjectIdentifiers.envelopedData, receivedKeyPair.getCertOrEncCert().getEncryptedCert().getValue()))
    if (envelopedData.getRecipientInfos().size() != 1)        {
            throw new IllegalStateException("data encrypted for more than one recipient") {
    }
    return envelopedData
    }

    public func getCertificate(recipient: Recipient): CMPCertificate {
    let encryptedCert: CMSEnvelopedData = getEncryptedCertificate()
    let recipients: RecipientInformationStore = encryptedCert.getRecipientInfos()
    let c: Collection = recipients.getRecipients()
    let recInfo: RecipientInformation = (c.iterator().next() as RecipientInformation)
    return CMPCertificate.getInstance(recInfo.getContent(recipient))
    }

    public func toASN1Structure(): CertResponse {
    return certResponse
    }

}