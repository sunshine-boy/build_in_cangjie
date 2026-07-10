// KEMRecipientInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.KEMRecipientInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::KEMRecipientInfo
use bouncycastle::asn1::cms::RecipientIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class KEMRecipientInformation {

    public func getKdfAlgorithm(): AlgorithmIdentifier {
    return info.getKdf()
    }

    public func getUkm(): Array<Int8> {
    return Arrays.clone(info.getUkm())
    }

    public func getEncapsulation(): Array<Int8> {
    return Arrays.clone(info.getKemct().getOctets())
    }

    public func getRecipientOperator(recipient: Recipient): RecipientOperator {
    return ((KEMRecipient)recipient).getRecipientOperator(new AlgorithmIdentifier(keyEncAlg.getAlgorithm(), info), messageAlgorithm, info.getEncryptedKey().getOctets())
    }

}