// KeyTransRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.KeyTransRecipientInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::cms::KeyTransRecipientInfo
use bouncycastle::asn1::cms::RecipientIdentifier
use bouncycastle::asn1::cms::RecipientInfo
use bouncycastle::operator::AsymmetricKeyWrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException

class KeyTransRecipientInfoGenerator {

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
    return new RecipientInfo(new KeyTransRecipientInfo(recipId, wrapper.getAlgorithmIdentifier(),            new DEROctetString(encryptedKeyBytes)))
    }

}