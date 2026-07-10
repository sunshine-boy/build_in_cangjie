// RootCaKeyUpdateContent.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.RootCaKeyUpdateContent
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class RootCaKeyUpdateContent {

    static public func getInstance(o: Any): RootCaKeyUpdateContent {
    if (o instanceof RootCaKeyUpdateContent)        {
            return (RootCaKeyUpdateContent) {
        o
    }
    if (o != null)        {
            return new RootCaKeyUpdateContent(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getNewWithNew(): CMPCertificate {
    return newWithNew
    }

    public func getNewWithOld(): CMPCertificate {
    return newWithOld
    }

    public func getOldWithNew(): CMPCertificate {
    return oldWithNew
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(newWithNew)
    if (newWithOld != null)        {
            v.append(new DERTaggedObject(true, 0, newWithOld)) {
    }
    if (oldWithNew != null)        {
            v.append(new DERTaggedObject(true, 1, oldWithNew)) {
    }
    return DERSequence(v)
    }

}