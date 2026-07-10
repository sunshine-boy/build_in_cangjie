// PKCS12SecretBag.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS12SecretBag
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::SecretBag

class PKCS12SecretBag {

    public func toASN1Structure(): SecretBag {
    return secretBag
    }

    public func getSecretTypeId(): ASN1ObjectIdentifier {
    return secretBag.getSecretTypeId()
    }

    public func getSecretValue(): ASN1Encodable {
    return secretBag.getSecretValue()
    }

}