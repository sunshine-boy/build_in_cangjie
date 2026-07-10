// CMSCompressedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSCompressedData
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::CompressedData
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::operator::InputExpander
use bouncycastle::operator::InputExpanderProvider
use bouncycastle::util::Encodable
use std::io

class for {

    public func getContentType(): ASN1ObjectIdentifier {
    return contentInfo.getContentType()
    }

    public func getCompressedContentType(): ASN1ObjectIdentifier {
    return comData.getEncapContentInfo().getContentType()
    }

    public func getContentStream(expanderProvider: InputExpanderProvider): CMSTypedStream {
    let content: ContentInfo = comData.getEncapContentInfo()
    let bytes: ASN1OctetString = getEncapsulatedContent(content)
    let expander: InputExpander = expanderProvider[comData.getCompressionAlgorithmIdentifier(])
    let zIn: InputStream = expander.getInputStream(bytes.getOctetStream())
    return new CMSTypedStream(content.getContentType(), zIn)
    }

    public func getContent(expanderProvider: InputExpanderProvider): Array<Int8> {
    let content: ContentInfo = comData.getEncapContentInfo()
    let bytes: ASN1OctetString = getEncapsulatedContent(content)
    let expander: InputExpander = expanderProvider[comData.getCompressionAlgorithmIdentifier(])
    let zIn: InputStream = expander.getInputStream(bytes.getOctetStream())
    try        {
            return CMSUtils.streamToByteArray(zIn);
        }
    catch (IOException e)        {
            throw new CMSException("exception reading compressed stream.", e);
        }
    }

    static public func getEncapsulatedContent(content: ContentInfo): ASN1OctetString {
    let eContent: ASN1Encodable = content.getContent()
    if (eContent == null)        {
            throw new CMSException("Missing content.") {
    }
    try        {
            return ASN1OctetString.getInstance(eContent);
        }
    catch (ClassCastException e)        {
            throw new CMSException("Malformed content.", e);
        }
    catch (IllegalArgumentException e)        {
            throw new CMSException("Malformed content.", e);
        }
    }

    public func toASN1Structure(): ContentInfo {
    return contentInfo
    }

    public func getEncoded(): Array<Int8> {
    return contentInfo.getEncoded()
    }

}