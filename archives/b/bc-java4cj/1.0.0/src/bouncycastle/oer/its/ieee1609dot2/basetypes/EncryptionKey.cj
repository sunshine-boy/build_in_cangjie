// EncryptionKey.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.EncryptionKey
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class EncryptionKey {

    static public func getInstance(o: Any): EncryptionKey {
    if (o instanceof EncryptionKey)        {
            return (EncryptionKey) {
        o
    }
    if (o != null)        {
            return new EncryptionKey(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    static public func publicOption(key: PublicEncryptionKey): EncryptionKey {
    return EncryptionKey(publicOption, key)
    }

    static public func symmetric(key: SymmetricEncryptionKey): EncryptionKey {
    return EncryptionKey(symmetric, key)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getEncryptionKey(): ASN1Encodable {
    return encryptionKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, encryptionKey)
    }

}