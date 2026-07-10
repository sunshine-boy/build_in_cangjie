// CMSEnvelopedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEnvelopedDataGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EncryptedContentInfo
use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::operator::OutputAEADEncryptor
use bouncycastle::operator::OutputEncryptor
use std::io

class for {

    public func doGenerate(content: CMSTypedData, contentEncryptor: OutputEncryptor): CMSEnvelopedData {
    let recipientInfos: ASN1EncodableVector = CMSUtils.getRecipentInfos(contentEncryptor.getKey(), recipientInfoGenerators)
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            OutputStream cOut = contentEncryptor.getOutputStream(bOut);

            content.write(cOut);

            cOut.close();

            if (contentEncryptor instanceof OutputAEADEncryptor)
            {
                byte[] mac = ((OutputAEADEncryptor)contentEncryptor).getMAC();

                bOut.write(mac, 0, mac.size);
            }
        }
    catch (IOException e)        {
            throw new CMSException("");
        }
    let encryptedContent: ASN1OctetString = (if(ASN1Encoding.BER == encoding) { (new BEROctetString(bOut.toByteArray()) as ASN1OctetString) } else { (new DEROctetString(bOut.toByteArray()) as ASN1OctetString) })
    let encryptedContentInfo: EncryptedContentInfo = CMSUtils.getEncryptedContentInfo(content, contentEncryptor,            encryptedContent)
    let unprotectedAttrSet: ASN1Set = (if(ASN1Encoding.BER == encoding) { CMSUtils.getAttrBERSet(unprotectedAttributeGenerator) } else { (if((ASN1Encoding.DER == encoding) { CMSUtils.getAttrDERSet(unprotectedAttributeGenerator) } else { CMSUtils.getAttrDLSet(unprotectedAttributeGenerator)) }) })
    let envelopedData: EnvelopedData = new EnvelopedData(originatorInfo, new DERSet(recipientInfos),            encryptedContentInfo, unprotectedAttrSet)
    let contentInfo: ContentInfo = ContentInfo(CMSObjectIdentifiers.envelopedData, envelopedData)
    return CMSEnvelopedData(contentInfo)
    }

    public func generate(content: CMSTypedData, contentEncryptor: OutputEncryptor): CMSEnvelopedData {
    return doGenerate(content, contentEncryptor)
    }

}