// AltSignatureValue.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AltSignatureValue
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString

class AltSignatureValue {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): AltSignatureValue {
    return getInstance(ASN1BitString.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): AltSignatureValue {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.altSignatureValue))
    }

    public func getSignature(): ASN1BitString {
    return signature
    }

    public func toASN1Primitive(): ASN1Primitive {
    return signature
    }

}