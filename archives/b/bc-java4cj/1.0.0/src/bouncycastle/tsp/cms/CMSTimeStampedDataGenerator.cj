// CMSTimeStampedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.tsp.cms.CMSTimeStampedDataGenerator
// 模块: bouncycastle::tsp::cms

use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::Evidence
use bouncycastle::asn1::cms::TimeStampAndCRL
use bouncycastle::asn1::cms::TimeStampTokenEvidence
use bouncycastle::asn1::cms::TimeStampedData
use bouncycastle::cms::CMSException
use bouncycastle::tsp::TimeStampToken
use bouncycastle::util::io::Streams
use std::io

class CMSTimeStampedDataGenerator {

    public func generate(timeStamp: TimeStampToken): CMSTimeStampedData {
    return generate(timeStamp, (InputStream)null)
    }

}