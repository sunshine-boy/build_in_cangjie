// SecretBag.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.SecretBag
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class SecretBag {

    static public func getInstance(o: Any): SecretBag {
    if (o instanceof SecretBag)        {
            return (SecretBag) {
        o
    }
    else if (o != null)        {
            return new SecretBag(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getSecretTypeId(): ASN1ObjectIdentifier {
    return secretTypeId
    }

    public func getSecretValue(): ASN1Encodable {
    return secretValue
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(secretTypeId, new DERTaggedObject(0, secretValue))
    }

}