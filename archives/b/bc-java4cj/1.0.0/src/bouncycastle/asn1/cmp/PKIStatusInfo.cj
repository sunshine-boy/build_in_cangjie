// PKIStatusInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIStatusInfo
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use std::math

class PKIStatusInfo {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): PKIStatusInfo {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getStatus(): BigInt {
    return status.getValue()
    }

    public func getStatusObject(): ASN1Integer {
    return status
    }

    public func getStatusString(): PKIFreeText {
    return statusString
    }

    public func getFailInfo(): ASN1BitString {
    return failInfo
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(status)
    if (statusString != null)        {
            v.add(statusString) {
    }
    if (failInfo != null)        {
            v.add(failInfo) {
    }
    return DERSequence(v)
    }

}