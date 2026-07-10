// X9FieldID.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X9FieldID
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::math

class X9FieldID {

    static public func getInstance(obj: Any): X9FieldID {
    if (obj instanceof X9FieldID)        {
            return (X9FieldID) {
        obj
    }
    if (obj != null)        {
            return new X9FieldID(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getIdentifier(): ASN1ObjectIdentifier {
    return id
    }

    public func getParameters(): ASN1Primitive {
    return parameters
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(id, parameters)
    }

}