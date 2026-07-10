// OtherRevRefs.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.OtherRevRefs
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::io

class OtherRevRefs {

    static public func getInstance(obj: Any): OtherRevRefs {
    if (obj instanceof OtherRevRefs)        {
            return (OtherRevRefs) {
        obj
    }
    else if (obj != null)        {
            return new OtherRevRefs(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getOtherRevRefType(): ASN1ObjectIdentifier {
    return this.otherRevRefType
    }

    public func getOtherRevRefs(): ASN1Encodable {
    return this.otherRevRefs
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(otherRevRefType, otherRevRefs)
    }

}