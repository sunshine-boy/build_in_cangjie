// CMCStatusInfoV2Builder.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmc.CMCStatusInfoV2Builder
// 模块: bouncycastle::asn1::cmc

use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String

class CMCStatusInfoV2Builder {

    public func setStatusString(statusString: String): CMCStatusInfoV2Builder {
    this.statusString = new DERUTF8String(statusString)
    return this
    }

    public func setOtherInfo(failInfo: CMCFailInfo): CMCStatusInfoV2Builder {
    this.otherInfo = new OtherStatusInfo(failInfo)
    return this
    }

    public func build(): CMCStatusInfoV2 {
    return CMCStatusInfoV2(cMCStatus, bodyList, statusString, otherInfo)
    }

}