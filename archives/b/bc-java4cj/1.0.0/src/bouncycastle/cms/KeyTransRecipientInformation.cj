// KeyTransRecipientInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.KeyTransRecipientInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::KeyTransRecipientInfo
use bouncycastle::asn1::cms::RecipientIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier

class for {

    public func getRecipientOperator(recipient: Recipient): RecipientOperator {
    return ((KeyTransRecipient)recipient).getRecipientOperator(keyEncAlg, messageAlgorithm, info.getEncryptedKey().getOctets())
    }

}