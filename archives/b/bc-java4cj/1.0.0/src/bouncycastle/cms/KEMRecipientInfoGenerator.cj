// KEMRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.KEMRecipientInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::KEMRecipientInfo
use bouncycastle::asn1::cms::OtherRecipientInfo
use bouncycastle::asn1::cms::RecipientIdentifier
use bouncycastle::asn1::cms::RecipientInfo
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException

class KEMRecipientInfoGenerator {

    public func generate(contentEncryptionKey: GenericKey): RecipientInfo {
    var encryptedKeyBytes: Array<Int8>
    try        {
            encryptedKeyBytes = wrapper.generateWrappedKey(contentEncryptionKey);
        }
    catch (OperatorException e)        {
            throw new CMSException("exception wrapping content key: " + e.getMessage(), e);
        }
    var recipId: RecipientIdentifier
    if (issuerAndSerial != null)        {
            recipId = new RecipientIdentifier(issuerAndSerial) {
    }
    else        {
            recipId = new RecipientIdentifier(new DEROctetString(subjectKeyIdentifier));
        }
    return new RecipientInfo(new OtherRecipientInfo(CMSObjectIdentifiers.id_ori_kem,            new KEMRecipientInfo(recipId, wrapper.getAlgorithmIdentifier(), new DEROctetString(wrapper.getEncapsulation()), wrapper.getKdfAlgorithmIdentifier(), wrapper.getKekLength(), null, wrapper.getWrapAlgorithmIdentifier(),            new DEROctetString(encryptedKeyBytes))))
    }

}