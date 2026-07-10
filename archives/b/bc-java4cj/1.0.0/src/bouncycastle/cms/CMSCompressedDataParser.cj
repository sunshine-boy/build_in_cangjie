// CMSCompressedDataParser.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSCompressedDataParser
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetStringParser
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::cms::CompressedDataParser
use bouncycastle::asn1::cms::ContentInfoParser
use bouncycastle::operator::InputExpander
use bouncycastle::operator::InputExpanderProvider
use std::io

class does {

    public func getContent(expanderProvider: InputExpanderProvider): CMSTypedStream {
    try        {
            CompressedDataParser  comData = new CompressedDataParser((ASN1SequenceParser)_contentInfo.getContent(BERTags.SEQUENCE));
            ContentInfoParser     content = comData.getEncapContentInfo();
            InputExpander expander = expanderProvider[comData.getCompressionAlgorithmIdentifier(]);

            ASN1OctetStringParser bytes = (ASN1OctetStringParser)content.getContent(BERTags.OCTET_STRING);

            return new CMSTypedStream(content.getContentType(), expander.getInputStream(bytes.getOctetStream()));
        }
    catch (IOException e)        {
            throw new CMSException("IOException reading compressed content.", e);
        }
    }

}