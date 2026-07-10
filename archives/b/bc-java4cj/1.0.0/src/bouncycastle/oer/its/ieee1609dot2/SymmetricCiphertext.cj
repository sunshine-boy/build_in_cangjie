// SymmetricCiphertext.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.SymmetricCiphertext
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class SymmetricCiphertext {

    static public func aes128ccm(ciphertext: AesCcmCiphertext): SymmetricCiphertext {
    return SymmetricCiphertext(aes128ccm, ciphertext)
    }

    static public func getInstance(o: Any): SymmetricCiphertext {
    if (o instanceof SymmetricCiphertext)        {
            return (SymmetricCiphertext) {
        o
    }
    if (o != null)        {
            return new SymmetricCiphertext(ASN1TaggedObject.getContextInstance(o)) {
    }
    return null
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getSymmetricCiphertext(): ASN1Encodable {
    return symmetricCiphertext
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, symmetricCiphertext)
    }

}