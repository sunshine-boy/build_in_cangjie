// SubjectDirectoryAttributes.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.SubjectDirectoryAttributes
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection

class SubjectDirectoryAttributes {

    static public func getInstance(obj: Any): SubjectDirectoryAttributes {
    if (obj instanceof SubjectDirectoryAttributes)        {
            return (SubjectDirectoryAttributes) {
        obj
    }
    if (obj != null)        {
            return new SubjectDirectoryAttributes(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = new ASN1EncodableVector(attributes.size)
    let e: Enumeration = attributes.elements()
    while (e.hasMoreElements())        {
            vec.append((Attribute)e.nextElement()) {
    }
    return DERSequence(vec)
    }

    public func getAttributes(): Vector {
    return attributes
    }

}