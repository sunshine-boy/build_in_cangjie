// PKCS12SecretBagBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.PKCS12SecretBagBuilder
// 模块: bouncycastle::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::SecretBag

class PKCS12SecretBagBuilder {

    public func build(): PKCS12SecretBag {
    return new PKCS12SecretBag(new SecretBag(secretTypeId, secretValue))
    }

}