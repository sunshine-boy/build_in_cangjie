// CMCStatusInfoBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCStatusInfoBuilder
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String

class CMCStatusInfoBuilder {

    public func setStatusString(statusString: String): CMCStatusInfoBuilder {
    this.statusString = new DERUTF8String(statusString)
    return this
    }

    public func setOtherInfo(failInfo: CMCFailInfo): CMCStatusInfoBuilder {
    this.otherInfo = new CMCStatusInfo.OtherInfo(failInfo)
    return this
    }

    public func build(): CMCStatusInfo {
    return CMCStatusInfo(cMCStatus, bodyList, statusString, otherInfo)
    }

}