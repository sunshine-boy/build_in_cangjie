// CMSTimeStampedGenerator.cj — 自动翻译
// 源: org.bouncycastle.tsp.cms.CMSTimeStampedGenerator
// 模块: bouncycastle::tsp::cms

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::cms::Attributes
use bouncycastle::asn1::cms::MetaData
use bouncycastle::cms::CMSException
use bouncycastle::operator::DigestCalculator
use bouncycastle::util::Integers
use std::net

class CMSTimeStampedGenerator {

    public func setDataUri(dataUri: URL) {
    this.dataUri = dataUri
    }

    public func setMetaData(hashProtected: Bool, fileName: String, mediaType: String) {
    setMetaData(hashProtected, fileName, mediaType, null)
    }

    public func initialiseMessageImprintDigestCalculator(calculator: DigestCalculator) {
    let util: MetaDataUtil = MetaDataUtil(metaData)
    util.initialiseMessageImprintDigestCalculator(calculator)
    }

}