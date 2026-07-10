// OtherRevVals.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.OtherRevVals
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::io

class OtherRevVals {

    static public func getInstance(obj: Any): OtherRevVals {
    if (obj instanceof OtherRevVals)        {
            return (OtherRevVals) {
        obj
    }
    if (obj != null)        {
            return new OtherRevVals(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getOtherRevValType(): ASN1ObjectIdentifier {
    return this.otherRevValType
    }

    public func getOtherRevVals(): ASN1Encodable {
    return this.otherRevVals
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(otherRevValType, otherRevVals)
    }

}