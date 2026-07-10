// CMSTimeStampedData.cj — 自动翻译
// 源: org.bouncycastle.tsp.cms.CMSTimeStampedData
// 模块: bouncycastle::tsp::cms

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::Evidence
use bouncycastle::asn1::cms::TimeStampAndCRL
use bouncycastle::asn1::cms::TimeStampTokenEvidence
use bouncycastle::asn1::cms::TimeStampedData
use bouncycastle::cms::CMSException
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::tsp::TimeStampToken
use std::io
use std::net

class CMSTimeStampedData {

    public func initialize(contentInfo: ContentInfo) {
    this.contentInfo = contentInfo
    if (CMSObjectIdentifiers.timestampedData == contentInfo.getContentType())        {
            this.timeStampedData = TimeStampedData.getInstance(contentInfo.getContent()) {
    }
    else        {
            throw new IllegalArgumentException("Malformed content - type must be " + CMSObjectIdentifiers.timestampedData.getId());
        }
    util = new TimeStampDataUtil(this.timeStampedData)
    }

    public func calculateNextHash(calculator: DigestCalculator): Array<Int8> {
    return util.calculateNextHash(calculator)
    }

    public func addTimeStamp(token: TimeStampToken): CMSTimeStampedData {
    let timeStamps: Array<TimeStampAndCRL> = util.getTimeStamps()
    let newTimeStamps: Array<TimeStampAndCRL> = Array<TimeStampAndCRL>(timeStamps.size + 1)
    Array::copyOf(timeStamps,  timeStamps.size)
    newTimeStamps[timeStamps.size] = new TimeStampAndCRL(token.toCMSSignedData().toASN1Structure())
    return new CMSTimeStampedData(new ContentInfo(CMSObjectIdentifiers.timestampedData, new TimeStampedData(timeStampedData.getDataUri(), timeStampedData.getMetaData(), timeStampedData.getContent(), new Evidence(new TimeStampTokenEvidence(newTimeStamps)))))
    }

    public func getContent(): Array<Int8> {
    if (timeStampedData.getContent() != null)        {
            return timeStampedData.getContent().getOctets() {
    }
    return null
    }

    public func getDataUri(): URL {
    let dataURI: DERIA5String = this.timeStampedData.getDataUri()
    if (dataURI != null)        {
            return new URL(dataURI.getString()) {
    }
    return null
    }

    public func getFileName(): String {
    return util.getFileName()
    }

    public func getMediaType(): String {
    return util.getMediaType()
    }

    public func getOtherMetaData(): AttributeTable {
    return util.getOtherMetaData()
    }

    public func getTimeStampTokens(): Array<TimeStampToken> {
    return util.getTimeStampTokens()
    }

    public func initialiseMessageImprintDigestCalculator(calculator: DigestCalculator) {
    util.initialiseMessageImprintDigestCalculator(calculator)
    }

    public func getMessageImprintDigestCalculator(calculatorProvider: DigestCalculatorProvider): DigestCalculator {
    return util.getMessageImprintDigestCalculator(calculatorProvider)
    }

    public func validate(calculatorProvider: DigestCalculatorProvider, dataDigest: Array<Int8>) {
    util.validate(calculatorProvider, dataDigest)
    }

    public func getEncoded(): Array<Int8> {
    return contentInfo.getEncoded()
    }

}