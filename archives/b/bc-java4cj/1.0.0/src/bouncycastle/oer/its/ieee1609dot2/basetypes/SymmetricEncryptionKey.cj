// SymmetricEncryptionKey.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.SymmetricEncryptionKey
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject

class SymmetricEncryptionKey {

    static public func getInstance(o: Any): SymmetricEncryptionKey {
    if (o instanceof SymmetricEncryptionKey)        {
            return (SymmetricEncryptionKey) {
        o
    }
    if (o != null)        {
            return new SymmetricEncryptionKey(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func aes128ccm(octetString: Array<Int8>): SymmetricEncryptionKey {
    return new SymmetricEncryptionKey(aes128ccm, new DEROctetString(octetString))
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getSymmetricEncryptionKey(): ASN1Encodable {
    return symmetricEncryptionKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, symmetricEncryptionKey)
    }

}