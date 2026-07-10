// KEKRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.KEKRecipientInfoGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::KEKIdentifier
use bouncycastle::asn1::cms::KEKRecipientInfo
use bouncycastle::asn1::cms::RecipientInfo
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::operator::SymmetricKeyWrapper

class KEKRecipientInfoGenerator {

    public func generate(contentEncryptionKey: GenericKey): RecipientInfo {
    try        {
            ASN1OctetString encryptedKey = new DEROctetString(wrapper.generateWrappedKey(contentEncryptionKey));

            return new RecipientInfo(new KEKRecipientInfo(kekIdentifier, wrapper.getAlgorithmIdentifier(), encryptedKey));
        }
    catch (OperatorException e)        {
            throw new CMSException("exception wrapping content key: " + e.getMessage(), e);
        }
    }

}