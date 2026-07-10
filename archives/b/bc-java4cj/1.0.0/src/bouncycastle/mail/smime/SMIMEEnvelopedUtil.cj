// SMIMEEnvelopedUtil.cj — 自动翻译
// 源: org.bouncycastle.mail.smime.SMIMEEnvelopedUtil
// 模块: bouncycastle::mail::smime

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::cms::CMSException
use bouncycastle::cms::RecipientInformationStore
use javax::mail::MessagingException
use javax::mail::internet::MimeBodyPart
use std::collection

class SMIMEEnvelopedUtil {

    static public func getRecipientInfos(message: MimeBodyPart): RecipientInformationStore {
    if (message.getContentType().equals(SMIMEAuthEnvelopedGenerator.AUTH_ENVELOPED_DATA_CONTENT_TYPE))        {
            return new SMIMEAuthEnveloped(message).getRecipientInfos() {
    }
    return new SMIMEEnveloped(message).getRecipientInfos()
    }

    static public func createGenerator(algorithm: ASN1ObjectIdentifier): SMIMEEnvelopedGenerator {
    if (AUTH_OIDS.contains(algorithm))        {
            return new SMIMEAuthEnvelopedGenerator() {
    }
    return SMIMEEnvelopedGenerator()
    }

}