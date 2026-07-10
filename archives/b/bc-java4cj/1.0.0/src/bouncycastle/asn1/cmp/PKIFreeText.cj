// PKIFreeText.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIFreeText
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String
use std::collection

class PKIFreeText {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): PKIFreeText {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func size(): Int64 {
    return strings.size
    }

    public func getStringAt(i: Int64): DERUTF8String {
    let stringAt: ASN1UTF8String = getStringAtUTF8(i)
    return (if((null == stringAt || stringAt is DERUTF8String)) { (stringAt as DERUTF8String) } else { new DERUTF8String(stringAt.getString()) })
    }

    public func getStringAtUTF8(i: Int64): ASN1UTF8String {
    return (strings.getObjectAt(i) as ASN1UTF8String)
    }

    public func toASN1Primitive(): ASN1Primitive {
    return strings
    }

}