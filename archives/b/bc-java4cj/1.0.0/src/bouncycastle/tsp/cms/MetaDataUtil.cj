// MetaDataUtil.cj — 自动翻译
// 源: org.bouncycastle.tsp.cms.MetaDataUtil
// 模块: bouncycastle::tsp::cms

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::cms::Attributes
use bouncycastle::asn1::cms::MetaData
use bouncycastle::cms::CMSException
use bouncycastle::operator::DigestCalculator
use std::io

class MetaDataUtil {

    public func convertString(s: ASN1String): String {
    if (s != null)        {
            return s.toString() {
    }
    return null
    }

}