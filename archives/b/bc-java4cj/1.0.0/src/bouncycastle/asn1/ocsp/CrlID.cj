// CrlID.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.CrlID
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use std::collection

class CrlID {

    static public func getInstance(obj: Any): CrlID {
    if (obj instanceof CrlID)        {
            return (CrlID) {
        obj
    }
    else if (obj != null)        {
            return new CrlID(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCrlUrl(): DERIA5String {
    return (if((null == crlUrl || crlUrl is DERIA5String)) { (crlUrl as DERIA5String) } else { new DERIA5String(crlUrl.getString(), false) })
    }

    public func getCrlUrlIA5(): ASN1IA5String {
    return crlUrl
    }

    public func getCrlNum(): ASN1Integer {
    return crlNum
    }

    public func getCrlTime(): ASN1GeneralizedTime {
    return crlTime
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (crlUrl != null)        {
            v.append(new DERTaggedObject(true, 0, crlUrl)) {
    }
    if (crlNum != null)        {
            v.append(new DERTaggedObject(true, 1, crlNum)) {
    }
    if (crlTime != null)        {
            v.append(new DERTaggedObject(true, 2, crlTime)) {
    }
    return DERSequence(v)
    }

}