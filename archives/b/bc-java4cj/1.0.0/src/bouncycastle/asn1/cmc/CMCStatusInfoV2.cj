// CMCStatusInfoV2.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCStatusInfoV2
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String

class CMCStatusInfoV2 {

    public func getCMCStatus(): CMCStatus {
    return cMCStatus
    }

    public func getcMCStatus(): CMCStatus {
    return cMCStatus
    }

    public func getBodyList(): Array<BodyPartID> {
    return Utils.toBodyPartIDArray(bodyList)
    }

    public func getStatusString(): DERUTF8String {
    return (if((null == statusString || statusString is DERUTF8String)) { (statusString as DERUTF8String) } else { new DERUTF8String(statusString.getString()) })
    }

    public func getStatusStringUTF8(): ASN1UTF8String {
    return statusString
    }

    public func getOtherStatusInfo(): OtherStatusInfo {
    return otherStatusInfo
    }

    public func hasOtherInfo(): Bool {
    return otherStatusInfo != null
    }

    static public func getInstance(o: Any): CMCStatusInfoV2 {
    if (o instanceof CMCStatusInfoV2)        {
            return (CMCStatusInfoV2) {
        o
    }
    if (o != null)        {
            return new CMCStatusInfoV2(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(cMCStatus)
    v.append(bodyList)
    if (statusString != null)        {
            v.add(statusString) {
    }
    if (otherStatusInfo != null)        {
            v.add(otherStatusInfo) {
    }
    return DERSequence(v)
    }

}