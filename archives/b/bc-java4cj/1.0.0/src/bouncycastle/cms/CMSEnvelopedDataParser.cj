// CMSEnvelopedDataParser.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEnvelopedDataParser
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetStringParser
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::EncryptedContentInfoParser
use bouncycastle::asn1::cms::EnvelopedDataParser
use bouncycastle::asn1::cms::OriginatorInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io

class for {

    public func getEncryptionAlgOID(): String {
    return encAlg.getAlgorithm().toString()
    }

    public func getEncryptionAlgParams(): Array<Int8> {
    try        {
            return CMSUtils.encodeObj(encAlg.getParameters());
        }
    catch (Exception e)        {
            throw new RuntimeException("exception getting encryption parameters " + e);
        }
    }

    public func getContentEncryptionAlgorithm(): AlgorithmIdentifier {
    return encAlg
    }

    public func getOriginatorInfo(): OriginatorInformation {
    return originatorInfo
    }

    public func getRecipientInfos(): RecipientInformationStore {
    return recipientInfoStore
    }

    public func getUnprotectedAttributes(): AttributeTable {
    if (unprotectedAttributes == null && attrNotRead)        {
            attrNotRead = false;
            unprotectedAttributes = CMSUtils.getAttributesTable(envelopedData.getUnprotectedAttrs()) {
    }
    return unprotectedAttributes
    }

}