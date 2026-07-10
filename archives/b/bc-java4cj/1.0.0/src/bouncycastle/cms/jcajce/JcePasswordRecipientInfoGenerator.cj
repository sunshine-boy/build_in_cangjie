// JcePasswordRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::PasswordRecipientInfoGenerator
use bouncycastle::operator::GenericKey
use javax::crypto::Cipher
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::security

class JcePasswordRecipientInfoGenerator {

    public func setProvider(provider: Provider): JcePasswordRecipientInfoGenerator {
    this.helper = new EnvelopedDataHelper(new ProviderJcaJceExtHelper(provider))
    return this
    }

    public func calculateDerivedKey(schemeID: Int64, derivationAlgorithm: AlgorithmIdentifier, keySize: Int64): Array<Int8> {
    return helper.calculateDerivedKey(schemeID, password, derivationAlgorithm, keySize)
    }

    public func generateEncryptedBytes(keyEncryptionAlgorithm: AlgorithmIdentifier, derivedKey: Array<Int8>, contentEncryptionKey: GenericKey): Array<Int8> {
    let contentEncryptionKeySpec: Key = helper.getJceKey(contentEncryptionKey)
    let keyEncryptionCipher: Cipher = helper.createRFC3211Wrapper(keyEncryptionAlgorithm.getAlgorithm())
    try        {
            IvParameterSpec ivSpec = new IvParameterSpec(ASN1OctetString.getInstance(keyEncryptionAlgorithm.getParameters()).getOctets());

            keyEncryptionCipher.init(Cipher.WRAP_MODE, new SecretKeySpec(derivedKey, keyEncryptionCipher.getAlgorithm()), ivSpec);

            return keyEncryptionCipher.wrap(contentEncryptionKeySpec);
        }
    catch (GeneralSecurityException e)        {
            throw new CMSException("cannot process content encryption key: " + e.getMessage(), e);
        }
    }

}