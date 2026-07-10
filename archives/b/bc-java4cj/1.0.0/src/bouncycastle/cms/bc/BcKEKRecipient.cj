// BcKEKRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcKEKRecipient
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::AbstractRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::cms::KEKRecipient
use bouncycastle::crypto::CipherParameters
use bouncycastle::operator::OperatorException
use bouncycastle::operator::SymmetricKeyUnwrapper
use bouncycastle::operator::bc::BcSymmetricKeyUnwrapper
use std::collection

class BcKEKRecipient {

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): BcKEKRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): CipherParameters {
    if (!isContentAlgorithmAllowed(contentEncryptionAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + contentEncryptionAlgorithm.getAlgorithm()) {
    }
    checkTagSize(contentEncryptionAlgorithm)
    try        {
            return CMSUtils.getBcKey(unwrapper.generateUnwrappedKey(contentEncryptionAlgorithm, encryptedContentEncryptionKey));
        }
    catch (OperatorException e)        {
            throw new CMSException("exception unwrapping key: " + e.getMessage(), e);
        }
    }

}