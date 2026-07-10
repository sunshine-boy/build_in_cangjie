// EncryptedDataEncryptionKey.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.EncryptedDataEncryptionKey
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::oer::its::ieee1609dot2::basetypes::EciesP256EncryptedKey

class EncryptedDataEncryptionKey {

    static public func getInstance(o: Any): EncryptedDataEncryptionKey {
    if (o instanceof EncryptedDataEncryptionKey)        {
            return (EncryptedDataEncryptionKey) {
        o
    }
    if (o != null)        {
            return new EncryptedDataEncryptionKey(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getEncryptedDataEncryptionKey(): ASN1Encodable {
    return encryptedDataEncryptionKey
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, encryptedDataEncryptionKey)
    }

    static public func eciesNistP256(value: EciesP256EncryptedKey): EncryptedDataEncryptionKey {
    return EncryptedDataEncryptionKey(eciesNistP256, value)
    }

    static public func eciesBrainpoolP256r1(value: EciesP256EncryptedKey): EncryptedDataEncryptionKey {
    return EncryptedDataEncryptionKey(eciesBrainpoolP256r1, value)
    }

}