// JcePasswordRecipient.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcePasswordRecipient
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::AbstractRecipient
use bouncycastle::cms::CMSAlgorithmNotAllowedException
use bouncycastle::cms::CMSException
use bouncycastle::cms::PasswordRecipient
use javax::crypto::Cipher
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class for {

    public func setPasswordConversionScheme(schemeID: Int64): JcePasswordRecipient {
    this.schemeID = schemeID
    return this
    }

    public func setProvider(provider: Provider): JcePasswordRecipient {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func setAllowedContentAlgorithms(allowedContentAlgorithms: HashSet<ASN1ObjectIdentifier>): JcePasswordRecipient {
    setAllowedContentAlgorithmSet(allowedContentAlgorithms)
    return this
    }

    public func setMinimumTagSize(tagSizeInBits: Int64): JcePasswordRecipient {
    setMinimumTagSizeInBits(tagSizeInBits)
    return this
    }

    public func extractSecretKey(keyEncryptionAlgorithm: AlgorithmIdentifier, contentEncryptionAlgorithm: AlgorithmIdentifier, derivedKey: Array<Int8>, encryptedContentEncryptionKey: Array<Int8>): Key {
    if (!isContentAlgorithmAllowed(contentEncryptionAlgorithm.getAlgorithm()))        {
            throw new CMSAlgorithmNotAllowedException("content-encryption algorithm not in recipient's allowed set: " + contentEncryptionAlgorithm.getAlgorithm()) {
    }
    checkTagSize(contentEncryptionAlgorithm)
    let keyEncryptionCipher: Cipher = helper.createRFC3211Wrapper(keyEncryptionAlgorithm.getAlgorithm())
    try        {
            IvParameterSpec ivSpec = new IvParameterSpec(ASN1OctetString.getInstance(keyEncryptionAlgorithm.getParameters()).getOctets());

            keyEncryptionCipher.init(Cipher.UNWRAP_MODE, new SecretKeySpec(derivedKey, keyEncryptionCipher.getAlgorithm()), ivSpec);

            return keyEncryptionCipher.unwrap(encryptedContentEncryptionKey, contentEncryptionAlgorithm.getAlgorithm().getId(), Cipher.SECRET_KEY);
        }
    catch (GeneralSecurityException e)        {
            throw new CMSException("cannot process content encryption key: " + e.getMessage(), e);
        }
    }

    public func calculateDerivedKey(schemeID: Int64, derivationAlgorithm: AlgorithmIdentifier, keySize: Int64): Array<Int8> {
    return helper.calculateDerivedKey(schemeID, password, derivationAlgorithm, keySize)
    }

    public func getPasswordConversionScheme(): Int64 {
    return schemeID
    }

    public func getPassword(): Array<Rune> {
    return password
    }

}