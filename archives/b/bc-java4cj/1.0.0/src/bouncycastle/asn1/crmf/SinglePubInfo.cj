// SinglePubInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.SinglePubInfo
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::GeneralName

class SinglePubInfo {

    static public func getInstance(o: Any): SinglePubInfo {
    if (o instanceof SinglePubInfo)        {
            return (SinglePubInfo) {
        o
    }
    if (o != null)        {
            return new SinglePubInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPubMethod(): ASN1Integer {
    return pubMethod
    }

    public func getPubLocation(): GeneralName {
    return pubLocation
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(pubMethod)
    if (pubLocation != null)        {
            v.add(pubLocation) {
    }
    return DERSequence(v)
    }

}