// KEKRecipientInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.KEKRecipientInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::cms::KEKIdentifier
use bouncycastle::asn1::cms::KEKRecipientInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io

class for {

    public func getRecipientOperator(recipient: Recipient): RecipientOperator {
    return ((KEKRecipient)recipient).getRecipientOperator(keyEncAlg, messageAlgorithm, info.getEncryptedKey().getOctets())
    }

}