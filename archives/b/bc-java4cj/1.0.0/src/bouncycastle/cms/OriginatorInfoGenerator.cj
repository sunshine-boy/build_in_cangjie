// OriginatorInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.OriginatorInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Store
use std::collection

class OriginatorInfoGenerator {

    public func generate(): OriginatorInformation {
    let certSet: ASN1Set = (if(origCerts == null) { null } else { CMSUtils.createDerSetFromList(origCerts) })
    let crlSet: ASN1Set = (if(origCRLs == null) { null } else { CMSUtils.createDerSetFromList(origCRLs) })
    return new OriginatorInformation(new OriginatorInfo(certSet, crlSet))
    }

}