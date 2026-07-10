// PasswordRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.PasswordRecipient
// 模块: bouncycastle::cms

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier

class PasswordRecipient {

    public func getName(): String {
    return hmac
    }

    public func getAlgorithmID(): AlgorithmIdentifier {
    return prfAlgID
    }

}