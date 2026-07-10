// PKIPublicationInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.PKIPublicationInfo
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::math

class PKIPublicationInfo {

    static public func getInstance(o: Any): PKIPublicationInfo {
    if (o instanceof PKIPublicationInfo)        {
            return (PKIPublicationInfo) {
        o
    }
    if (o != null)        {
            return new PKIPublicationInfo(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getAction(): ASN1Integer {
    return action
    }

    public func getPubInfos(): Array<SinglePubInfo> {
    if (pubInfos == null) {
        return null
    }
    let results: Array<SinglePubInfo> = Array<SinglePubInfo>(pubInfos.size)
    var i = 0
    while (i != results.size) {
        results[i] = SinglePubInfo.getInstance(pubInfos.getObjectAt(i))
        i++
    }
    return results
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    v.append(action)
    if (pubInfos != null)        {
            v.add(pubInfos) {
    }
    return DERSequence(v)
    }

}