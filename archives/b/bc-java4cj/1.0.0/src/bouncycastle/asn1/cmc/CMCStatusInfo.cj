// CMCStatusInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCStatusInfo
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String

class CMCStatusInfo {

    static public func getInstance(o: Any): CMCStatusInfo {
    if (o instanceof CMCStatusInfo)        {
            return (CMCStatusInfo) {
        o
    }
    if (o != null)        {
            return new CMCStatusInfo(ASN1Sequence.getInstance(o)) {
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
    if (otherInfo != null)        {
            v.add(otherInfo) {
    }
    return DERSequence(v)
    }

    public func getCMCStatus(): CMCStatus {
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

    public func hasOtherInfo(): Bool {
    return otherInfo != null
    }

    public func getOtherInfo(): OtherInfo {
    return otherInfo
    }

    public func isFailInfo(): Bool {
    return failInfo != null
    }

}