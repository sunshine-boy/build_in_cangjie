// CMSCompressedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSCompressedDataGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::CompressedData
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::OutputCompressor
use std::io

class for {

    public func generate(content: CMSTypedData, compressor: OutputCompressor): CMSCompressedData {
    var comAlgId: AlgorithmIdentifier
    var comOcts: ASN1OctetString
    try        {
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();
            OutputStream zOut = compressor.getOutputStream(bOut);

            content.write(zOut);

            zOut.close();

            comAlgId = compressor.getAlgorithmIdentifier();
            comOcts = new BEROctetString(bOut.toByteArray());
        }
    catch (IOException e)        {
            throw new CMSException("exception encoding data.", e);
        }
    let comContent: ContentInfo = new ContentInfo(                                    content.getContentType(), comOcts)
    let contentInfo: ContentInfo = new ContentInfo(                                    CMSObjectIdentifiers.compressedData,                                    new CompressedData(comAlgId, comContent))
    return CMSCompressedData(contentInfo)
    }

}