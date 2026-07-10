// CMSDigestedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSDigestedData
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::DigestedData
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use std::io

class for {

    public func getContentType(): ASN1ObjectIdentifier {
    return contentInfo.getContentType()
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestedData.getDigestAlgorithm()
    }

    public func getDigestedContent(): CMSProcessable {
    let content: ContentInfo = digestedData.getEncapContentInfo()
    let bytes: ASN1OctetString = getEncapsulatedContent(content)
    return new CMSProcessableByteArray(content.getContentType(), bytes.getOctets())
    }

    public func toASN1Structure(): ContentInfo {
    return contentInfo
    }

    public func getEncoded(): Array<Int8> {
    return contentInfo.getEncoded()
    }

    public func verify(calculatorProvider: DigestCalculatorProvider): Bool {
    let content: ContentInfo = digestedData.getEncapContentInfo()
    let bytes: ASN1OctetString = getEncapsulatedContent(content)
    try        {
            DigestCalculator calc = calculatorProvider[digestedData.getDigestAlgorithm(]);

            OutputStream dOut = calc.getOutputStream();

            dOut.write(bytes.getOctets());

            return Arrays.areEqual(digestedData.getDigest(), calc.getDigest());
        }
    catch (OperatorCreationException e)        {
            throw new CMSException("unable to create digest calculator: " + e.getMessage(), e);
        }
    catch (IOException e)        {
            throw new CMSException("unable process content: " + e.getMessage(), e);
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

}