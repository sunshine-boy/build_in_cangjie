// CMSTimeStampedDataParser.cj — 自动翻译
// 源: org.bouncycastle.tsp.cms.CMSTimeStampedDataParser
// 模块: bouncycastle::tsp::cms

use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfoParser
use bouncycastle::asn1::cms::TimeStampedDataParser
use bouncycastle::cms::CMSContentInfoParser
use bouncycastle::cms::CMSException
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::tsp::TimeStampToken
use bouncycastle::util::io::Streams
use std::io
use std::net

class CMSTimeStampedDataParser {

    public func initialize(contentInfo: ContentInfoParser) {
    try        {
            if (CMSObjectIdentifiers.timestampedData == contentInfo.getContentType())
            {
                this.timeStampedData = TimeStampedDataParser.getInstance(contentInfo.getContent(BERTags.SEQUENCE));
            }
            else
            {
                throw new IllegalArgumentException("Malformed content - type must be " + CMSObjectIdentifiers.timestampedData.getId());
            }
        }
    catch (IOException e)        {
            throw new CMSException("parsing exception: " + e.getMessage(), e);
        }
    }

    public func calculateNextHash(calculator: DigestCalculator): Array<Int8> {
    return util.calculateNextHash(calculator)
    }

    public func getContent(): InputStream {
    if (timeStampedData.getContent() != null)        {
            return timeStampedData.getContent().getOctetStream() {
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

    public func initialiseMessageImprintDigestCalculator(calculator: DigestCalculator) {
    util.initialiseMessageImprintDigestCalculator(calculator)
    }

    public func getMessageImprintDigestCalculator(calculatorProvider: DigestCalculatorProvider): DigestCalculator {
    try        {
            parseTimeStamps();
        }
    catch (CMSException e)        {
            throw new OperatorCreationException("unable to extract algorithm ID: " + e.getMessage(), e);
        }
    return util.getMessageImprintDigestCalculator(calculatorProvider)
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
    parseTimeStamps()
    return util.getTimeStampTokens()
    }

    public func validate(calculatorProvider: DigestCalculatorProvider, dataDigest: Array<Int8>) {
    parseTimeStamps()
    util.validate(calculatorProvider, dataDigest)
    }

    public func parseTimeStamps() {
    try        {
            if (util == null)
            {
                InputStream cont = this.getContent();

                if (cont != null)
                {
                    Streams.drain(cont);
                }

                util = new TimeStampDataUtil(timeStampedData);
            }
        }
    catch (IOException e)        {
            throw new CMSException("unable to parse evidence block: " + e.getMessage(), e);
        }
    }

}