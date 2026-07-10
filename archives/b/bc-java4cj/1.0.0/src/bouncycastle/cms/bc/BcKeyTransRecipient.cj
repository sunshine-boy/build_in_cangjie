// BcKeyTransRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcKeyTransRecipient
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::AbstractRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::cms::KeyTransRecipient
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::OperatorException
use bouncycastle::operator::bc::BcRSAAsymmetricKeyUnwrapper
use std::collection

class BcKeyTransRecipient {

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): BcKeyTransRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedEncryptionKey: Array<Int8>): CipherParameters {
    if (!isContentAlgorithmAllowed(encryptedKeyAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + encryptedKeyAlgorithm.getAlgorithm()) {
    }
    checkTagSize(encryptedKeyAlgorithm)
    let unwrapper: AsymmetricKeyUnwrapper = BcRSAAsymmetricKeyUnwrapper(keyEncryptionAlgorithm, recipientKey)
    try        {
            return CMSUtils.getBcKey(unwrapper.generateUnwrappedKey(encryptedKeyAlgorithm, encryptedEncryptionKey));
        }
    catch (OperatorException e)        {
            throw new CMSException("exception unwrapping key: " + e.getMessage(), e);
        }
    }

}