// RevocationValues.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.RevocationValues
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::ocsp::BasicOCSPResponse
use bouncycastle::asn1::x509::CertificateList
use std::collection

class RevocationValues {

    static public func getInstance(obj: Any): RevocationValues {
    if (obj instanceof RevocationValues)        {
            return (RevocationValues) {
        obj
    }
    else if (obj != null)        {
            return new RevocationValues(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getCrlVals(): Array<CertificateList> {
    if (null == this.crlVals) {
        return Array<CertificateList>(0)
    }
    let result: Array<CertificateList> = Array<CertificateList>(this.crlVals.size)
    for (idx in 0..result.size) {
        result[idx] = CertificateList.getInstance(this.crlVals                .getObjectAt(idx))
    }
    return result
    }

    public func getOcspVals(): Array<BasicOCSPResponse> {
    if (null == this.ocspVals) {
        return Array<BasicOCSPResponse>(0)
    }
    let result: Array<BasicOCSPResponse> = Array<BasicOCSPResponse>(this.ocspVals.size)
    for (idx in 0..result.size) {
        result[idx] = BasicOCSPResponse.getInstance(this.ocspVals                .getObjectAt(idx))
    }
    return result
    }

    public func getOtherRevVals(): OtherRevVals {
    return this.otherRevVals
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (null != this.crlVals)        {
            v.append(new DERTaggedObject(true, 0, this.crlVals)) {
    }
    if (null != this.ocspVals)        {
            v.append(new DERTaggedObject(true, 1, this.ocspVals)) {
    }
    if (null != this.otherRevVals)        {
            v.append(new DERTaggedObject(true, 2, this.otherRevVals.toASN1Primitive())) {
    }
    return DERSequence(v)
    }

}