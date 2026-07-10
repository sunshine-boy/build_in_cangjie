// Ieee1609Dot2Content.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.Ieee1609Dot2Content
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Arrays

class Ieee1609Dot2Content {

    static public func unsecuredData(value: Opaque): Ieee1609Dot2Content {
    return Ieee1609Dot2Content(unsecuredData, value)
    }

    static public func signedData(value: SignedData): Ieee1609Dot2Content {
    return Ieee1609Dot2Content(signedData, value)
    }

    static public func encryptedData(value: EncryptedData): Ieee1609Dot2Content {
    return Ieee1609Dot2Content(encryptedData, value)
    }

    static public func signedCertificateRequest(value: Opaque): Ieee1609Dot2Content {
    return Ieee1609Dot2Content(signedCertificateRequest, value)
    }

    static public func getInstance(src: Any): Ieee1609Dot2Content {
    if (src instanceof Ieee1609Dot2Content)        {
            return (Ieee1609Dot2Content) {
        src
    }
    if (src != null)        {
            return new Ieee1609Dot2Content(ASN1TaggedObject.getContextInstance(src)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, ieee1609Dot2Content)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getIeee1609Dot2Content(): ASN1Encodable {
    return ieee1609Dot2Content
    }

}