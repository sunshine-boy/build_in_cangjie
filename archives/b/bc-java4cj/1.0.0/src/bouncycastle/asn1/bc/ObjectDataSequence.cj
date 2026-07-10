// ObjectDataSequence.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.ObjectDataSequence
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::collection

class ObjectDataSequence {

    static public func getInstance(obj: Any): ObjectDataSequence {
    if (obj instanceof ObjectDataSequence)        {
            return (ObjectDataSequence) {
        obj
    }
    else if (obj != null)        {
            return new ObjectDataSequence(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(dataSequence)
    }

    public func iterator(): Iterator<ASN1Encodable> {
    return new Arrays.Iterator<ASN1Encodable>(dataSequence)
    }

}