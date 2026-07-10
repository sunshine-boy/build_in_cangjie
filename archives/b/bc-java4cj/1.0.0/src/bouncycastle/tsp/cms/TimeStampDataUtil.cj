// TimeStampDataUtil.cj — 自动翻译
// 源: org.bouncycastle.tsp.cms.TimeStampDataUtil
// 模块: bouncycastle::tsp::cms

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::Evidence
use bouncycastle::asn1::cms::TimeStampAndCRL
use bouncycastle::asn1::cms::TimeStampedData
use bouncycastle::asn1::cms::TimeStampedDataParser
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::tsp::TSPException
use bouncycastle::tsp::TimeStampToken
use bouncycastle::tsp::TimeStampTokenInfo
use bouncycastle::util::Arrays
use std::io

class TimeStampDataUtil {

    public func compareDigest(timeStampToken: TimeStampToken, digest: Array<Int8>) {
    let info: TimeStampTokenInfo = timeStampToken.getTimeStampInfo()
    let tsrMessageDigest: Array<Int8> = info.getMessageImprintDigest()
    if (!Arrays.areEqual(digest, tsrMessageDigest))        {
            throw new ImprintDigestInvalidException("hash calculated is different from MessageImprintDigest found in TimeStampToken", timeStampToken) {
    }
    }

}