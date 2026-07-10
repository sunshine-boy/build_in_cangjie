// CMSEncryptedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEncryptedDataGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EncryptedContentInfo
use bouncycastle::asn1::cms::EncryptedData
use bouncycastle::operator::OutputEncryptor
use std::io

class for {

    public func doGenerate(content: CMSTypedData, contentEncryptor: OutputEncryptor): CMSEncryptedData {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            OutputStream cOut = contentEncryptor.getOutputStream(bOut);

            content.write(cOut);

            cOut.close();
        }
    catch (IOException e)        {
            throw new CMSException("");
        }
    let encryptedContent: ASN1OctetString = new BEROctetString(bOut.toByteArray())
    let encryptedContentInfo: EncryptedContentInfo = CMSUtils.getEncryptedContentInfo(content, contentEncryptor,            encryptedContent)
    let unprotectedAttrSet: ASN1Set = CMSUtils.getAttrBERSet(unprotectedAttributeGenerator)
    let encryptedData: EncryptedData = EncryptedData(encryptedContentInfo, unprotectedAttrSet)
    let contentInfo: ContentInfo = ContentInfo(CMSObjectIdentifiers.encryptedData, encryptedData)
    return CMSEncryptedData(contentInfo)
    }

    public func generate(content: CMSTypedData, contentEncryptor: OutputEncryptor): CMSEncryptedData {
    return doGenerate(content, contentEncryptor)
    }

}