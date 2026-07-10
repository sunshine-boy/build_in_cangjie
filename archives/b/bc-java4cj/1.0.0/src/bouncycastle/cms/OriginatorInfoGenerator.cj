// OriginatorInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.OriginatorInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Store
use std::collection

class OriginatorInfoGenerator {

    public func generate(): OriginatorInformation {
    if (origCRLs != null)        {
            return new OriginatorInformation(new OriginatorInfo(CMSUtils.createDerSetFromList(origCerts), CMSUtils.createDerSetFromList(origCRLs))) {
    }
    else        {
            return new OriginatorInformation(new OriginatorInfo(CMSUtils.createDerSetFromList(origCerts), null));
        }
    }

}