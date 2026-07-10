// CMSAuthEnvelopedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::AuthEnvelopedData
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EncryptedContentInfo
use bouncycastle::operator::OutputAEADEncryptor
use std::io

class CMSAuthEnvelopedDataGenerator {

    public func doGenerate(content: CMSTypedData, contentEncryptor: OutputAEADEncryptor): CMSAuthEnvelopedData {
    let recipientInfos: ASN1EncodableVector = CMSUtils.getRecipentInfos(contentEncryptor.getKey(), recipientInfoGenerators)
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    var authenticatedAttrSet: ASN1Set
    try        {
            OutputStream cOut = contentEncryptor.getOutputStream(bOut);
            if (CMSAlgorithm.ChaCha20Poly1305 == contentEncryptor.getAlgorithmIdentifier(.getAlgorithm()))
            {
                // AEAD Ciphers process AAD at first
                authenticatedAttrSet = CMSUtils.processAuthAttrSet(authAttrsGenerator, contentEncryptor);
                content.write(cOut);
            }
            else
            {
                content.write(cOut);
                authenticatedAttrSet = CMSUtils.processAuthAttrSet(authAttrsGenerator, contentEncryptor);
            }

            cOut.close();
        }
    catch (IOException e)        {
            throw new CMSException("unable to process authenticated content: " + e.getMessage(), e);
        }
    let encryptedContent: ASN1OctetString = (if(ASN1Encoding.BER == encoding) { (new BEROctetString(bOut.toByteArray()) as ASN1OctetString) } else { (new DEROctetString(bOut.toByteArray()) as ASN1OctetString) })
    let mac: ASN1OctetString = new DEROctetString(contentEncryptor.getMAC())
    let encryptedContentInfo: EncryptedContentInfo = CMSUtils.getEncryptedContentInfo(content, contentEncryptor,            encryptedContent)
    let unprotectedAttrSet: ASN1Set = (if(ASN1Encoding.DER == encoding) { CMSUtils.getAttrDERSet(unauthAttrsGenerator) } else { CMSUtils.getAttrDLSet(unauthAttrsGenerator) })
    let authEnvelopedData: ASN1Encodable = new AuthEnvelopedData(originatorInfo, new DERSet(recipientInfos),            encryptedContentInfo, authenticatedAttrSet, mac, unprotectedAttrSet)
    let contentInfo: ContentInfo = ContentInfo(CMSObjectIdentifiers.authEnvelopedData, authEnvelopedData)
    return CMSAuthEnvelopedData(contentInfo)
    }

    public func generate(content: CMSTypedData, contentEncryptor: OutputAEADEncryptor): CMSAuthEnvelopedData {
    return doGenerate(content, contentEncryptor)
    }

}