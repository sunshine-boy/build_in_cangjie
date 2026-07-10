// EncryptedKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.EncryptedKey
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cms::EnvelopedData

class EncryptedKey {

    static public func getInstance(o: Any): EncryptedKey {
    if (o instanceof EncryptedKey)        {
            return (EncryptedKey) {
        o
    }
    else if (o instanceof ASN1TaggedObject)        {
            return new EncryptedKey(EnvelopedData.getInstance((ASN1TaggedObject)o, false));
        }
    else        {
            return new EncryptedKey(EncryptedValue.getInstance(o));
        }
    }

    public func isEncryptedValue(): Bool {
    return encryptedValue != null
    }

    public func getValue(): ASN1Encodable {
    if (encryptedValue != null) {
        return encryptedValue
    }
    return envelopedData
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (encryptedValue != null)        {
            return encryptedValue.toASN1Primitive() {
    }
    return DERTaggedObject(false, 0, envelopedData)
    }

}