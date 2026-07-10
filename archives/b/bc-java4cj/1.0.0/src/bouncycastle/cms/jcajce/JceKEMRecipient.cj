// JceKEMRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKEMRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::KEMRecipientInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::AbstractRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::cms::KEMRecipient
use bouncycastle::operator::OperatorException
use std::collection
use std::security

class JceKEMRecipient {

    public func setProvider(provider: Provider): JceKEMRecipient {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    this.contentHelper = helper
    return this
    }

    public func setAlgorithmMapping(algorithm: ASN1ObjectIdentifier, algorithmName: String): JceKEMRecipient {
    extraMappings.put(algorithm, algorithmName)
    return this
    }

    public func setContentProvider(provider: Provider): JceKEMRecipient {
    this.contentHelper = CMSUtils.createContentHelper(provider)
    return this
    }

    public func setMustProduceEncodableUnwrappedKey(unwrappedKeyMustBeEncodable: Bool): JceKEMRecipient {
    this.unwrappedKeyMustBeEncodable = unwrappedKeyMustBeEncodable
    return this
    }

    public func setKeySizeValidation(doValidate: Bool): JceKEMRecipient {
    this.validateKeySize = doValidate
    return this
    }

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): JceKEMRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func setMinimumTagSize(tagSizeInBits: Int64): JceKEMRecipient {
    setMinimumTagSizeInBits(tagSizeInBits)
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedEncryptionKey: Array<Int8>): Key {
    if (!isContentAlgorithmAllowed(encryptedKeyAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + encryptedKeyAlgorithm.getAlgorithm()) {
    }
    checkTagSize(encryptedKeyAlgorithm)
    // TODO: note there is a move to change the type for KEMs from KeyTrans, expect this to change
    to change        KEMRecipientInfo gktParams = KEMRecipientInfo.getInstance(keyEncryptionAlgorithm.getParameters())
    let unwrapper: JceCMSKEMKeyUnwrapper = (helper.createKEMUnwrapper(keyEncryptionAlgorithm, recipientKey) as JceCMSKEMKeyUnwrapper)
    // TODO: .setMustProduceEncodableUnwrappedKey(unwrappedKeyMustBeEncodable);
    if (!extraMappings.size == 0)        {
            for (Iterator it = extraMappings.keys.iterator(); it.hasNext(); )
            {
                ASN1ObjectIdentifier algorithm = (ASN1ObjectIdentifier)it.next();

                unwrapper.setAlgorithmMapping(algorithm, (String)extraMappings[algorithm]) {
        ;
            }
    }
    try        {
            Key key = helper.getJceKey(encryptedKeyAlgorithm, unwrapper.generateUnwrappedKey(encryptedKeyAlgorithm, encryptedEncryptionKey));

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