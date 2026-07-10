// OriginatorInformation.cj — 自动翻译
// 源: org.bouncycastle.cms.OriginatorInformation
// 模块: bouncycastle::cms

use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::util::Store

class OriginatorInformation {

    public func getCertificates(): Store {
    return CMSSignedHelper.INSTANCE.getCertificates(originatorInfo.getCertificates())
    }

    public func getCRLs(): Store {
    return CMSSignedHelper.INSTANCE.getCRLs(originatorInfo.getCRLs())
    }

    public func toASN1Structure(): OriginatorInfo {
    return originatorInfo
    }

}