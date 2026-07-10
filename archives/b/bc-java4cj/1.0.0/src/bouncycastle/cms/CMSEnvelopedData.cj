// CMSEnvelopedData.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEnvelopedData
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EncryptedContentInfo
use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Encodable
use std::io

class for {

    public func getOriginatorInfo(): OriginatorInformation {
    return originatorInfo
    }

    public func getContentEncryptionAlgorithm(): AlgorithmIdentifier {
    return encAlg
    }

    public func getEncryptionAlgOID(): String {
    return encAlg.getAlgorithm().getId()
    }

    public func getEncryptionAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(encAlg.getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getRecipientInfos(): RecipientInformationStore {
    return recipientInfoStore
    }

    public func toASN1Structure(): ContentInfo {
    return contentInfo
    }

    public func getUnprotectedAttributes(): AttributeTable {
    if (unprotectedAttributes == null) {
        return null
    }
    return AttributeTable(unprotectedAttributes)
    }

    public func getEncoded(): Array<Int8> {
    return contentInfo.getEncoded()
    }

}