// TimeStampedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.TimeStampedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::DERIA5String

class TimeStampedData {

    static public func getInstance(obj: Any): TimeStampedData {
    if (obj == null || obj instanceof TimeStampedData)        {
            return (TimeStampedData) {
        obj
    }
    return new TimeStampedData(ASN1Sequence.getInstance(obj))
    }

    public func getDataUri(): DERIA5String {
    return (if((null == dataUri || dataUri is DERIA5String)) { (dataUri as DERIA5String) } else { new DERIA5String(dataUri.getString(), false) })
    }

    public func getDataUriIA5(): ASN1IA5String {
    return dataUri
    }

    public func getMetaData(): MetaData {
    return metaData
    }

    public func getContent(): ASN1OctetString {
    return content
    }

    public func getTemporalEvidence(): Evidence {
    return temporalEvidence
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(version)
    if (dataUri != null)        {
            v.add(dataUri) {
    }
    if (metaData != null)        {
            v.add(metaData) {
    }
    if (content != null)        {
            v.add(content) {
    }
    v.append(temporalEvidence)
    return BERSequence(v)
    }

}