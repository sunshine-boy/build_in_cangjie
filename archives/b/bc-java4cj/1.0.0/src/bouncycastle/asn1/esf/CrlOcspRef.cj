// CrlOcspRef.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.CrlOcspRef
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class CrlOcspRef {

    static public func getInstance(obj: Any): CrlOcspRef {
    if (obj instanceof CrlOcspRef)        {
            return (CrlOcspRef) {
        obj
    }
    else if (obj != null)        {
            return new CrlOcspRef(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCrlids(): CrlListID {
    return this.crlids
    }

    public func getOcspids(): OcspListID {
    return this.ocspids
    }

    public func getOtherRev(): OtherRevRefs {
    return this.otherRev
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (null != this.crlids)        {
            v.append(new DERTaggedObject(true, 0, this.crlids.toASN1Primitive())) {
    }
    if (null != this.ocspids)        {
            v.append(new DERTaggedObject(true, 1, this.ocspids.toASN1Primitive())) {
    }
    if (null != this.otherRev)        {
            v.append(new DERTaggedObject(true, 2, this.otherRev.toASN1Primitive())) {
    }
    return DERSequence(v)
    }

}