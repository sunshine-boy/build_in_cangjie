// TimeStampedDataParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.TimeStampedDataParser
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1OctetStringParser
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::DERIA5String
use std::io

class TimeStampedDataParser {

    static public func getInstance(obj: Any): TimeStampedDataParser {
    if (obj instanceof ASN1Sequence)        {
            return new TimeStampedDataParser(((ASN1Sequence)obj).parser()) {
    }
    if (obj instanceof ASN1SequenceParser)        {
            return new TimeStampedDataParser((ASN1SequenceParser)obj) {
    }
    return null
    }

    public func getVersion(): Int64 {
    return version.getValue().intValue()
    }

    public func getDataUri(): DERIA5String {
    return (if((null == dataUri || dataUri is DERIA5String)) { (dataUri as DERIA5String) } else { new DERIA5String(dataUri.getString(), false) })
    }

    public func getDataUriIA5(): ASN1IA5String {
    return dataUri
    }

    public func getMetaData(): MetaData {
    return metaData
    }

    public func getContent(): ASN1OctetStringParser {
    return content
    }

    public func getTemporalEvidence(): Evidence {
    if (temporalEvidence == null)        {
            temporalEvidence = Evidence.getInstance(parser.readObject().toASN1Primitive()) {
    }
    return temporalEvidence
    }

}