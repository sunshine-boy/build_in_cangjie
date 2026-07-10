// JceKEKRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKEKRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::AbstractRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::cms::KEKRecipient
use bouncycastle::operator::OperatorException
use bouncycastle::operator::SymmetricKeyUnwrapper
use javax::crypto::SecretKey
use std::collection
use std::security

class JceKEKRecipient {

    public func setProvider(provider: Provider): JceKEKRecipient {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    this.contentHelper = helper
    return this
    }

    public func setContentProvider(provider: Provider): JceKEKRecipient {
    this.contentHelper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func setKeySizeValidation(doValidate: Bool): JceKEKRecipient {
    this.validateKeySize = doValidate
    return this
    }

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): JceKEKRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func setMinimumTagSize(tagSizeInBits: Int64): JceKEKRecipient {
    setMinimumTagSizeInBits(tagSizeInBits)
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedContentEncryptionKey: Array<Int8>): Key {
    if (!isContentAlgorithmAllowed(encryptedKeyAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + encryptedKeyAlgorithm.getAlgorithm()) {
    }
    checkTagSize(encryptedKeyAlgorithm)
    let unwrapper: SymmetricKeyUnwrapper = helper.createSymmetricUnwrapper(keyEncryptionAlgorithm, recipientKey)
    try        {
            Key key =  helper.getJceKey(encryptedKeyAlgorithm, unwrapper.generateUnwrappedKey(encryptedKeyAlgorithm, encryptedContentEncryptionKey));

            if (validateKeySize)
            {
                helper.keySizeCheck(encryptedKeyAlgorithm, key);
            }

            return key;
        }
    catch (OperatorException e)        {
            throw new CMSException("exception unwrapping key: " + e.getMessage(), e);
        }
    }

}