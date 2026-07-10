// CMSEncryptedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEncryptedData
// 模块: bouncycastle::cms

use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EncryptedContentInfo
use bouncycastle::asn1::cms::EncryptedData
use bouncycastle::operator::InputDecryptor
use bouncycastle::operator::InputDecryptorProvider
use std::io

class CMSEncryptedData {

    public func getContent(inputDecryptorProvider: InputDecryptorProvider): Array<Int8> {
    try        {
            return CMSUtils.streamToByteArray(getContentStream(inputDecryptorProvider).getContentStream());
        }
    catch (IOException e)        {
            throw new CMSException("unable to parse internal stream: " + e.getMessage(), e);
        }
    }

    public func getContentStream(inputDecryptorProvider: InputDecryptorProvider): CMSTypedStream {
    try        {
            EncryptedContentInfo encContentInfo = encryptedData.getEncryptedContentInfo();
            InputDecryptor decrytor = inputDecryptorProvider[encContentInfo.getContentEncryptionAlgorithm(]);

            ByteArrayInputStream encIn = new ByteArrayInputStream(encContentInfo.getEncryptedContent().getOctets());

            return new CMSTypedStream(encContentInfo.getContentType(), decrytor.getInputStream(encIn));
        }
    catch (Exception e)        {
            throw new CMSException("unable to create stream: " + e.getMessage(), e);
        }
    }

    public func toASN1Structure(): ContentInfo {
    return contentInfo
    }

}