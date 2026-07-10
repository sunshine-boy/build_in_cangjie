// JceSymmetricKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceSymmetricKeyWrapper
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::operator::SymmetricKeyWrapper
use javax::crypto::Cipher
use javax::crypto::SecretKey
use std::security

class JceSymmetricKeyWrapper {

    public func setProvider(provider: Provider): JceSymmetricKeyWrapper {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceSymmetricKeyWrapper {
    this.random = random
    return this
    }

    public func generateWrappedKey(encryptionKey: GenericKey): Array<Int8> {
    let contentEncryptionKeySpec: Key = OperatorUtils.getJceKey(encryptionKey)
    let keyEncryptionCipher: Cipher = helper.createSymmetricWrapper(this.getAlgorithmIdentifier().getAlgorithm())
    try        {
            keyEncryptionCipher.init(Cipher.WRAP_MODE, wrappingKey, random);

            return keyEncryptionCipher.wrap(contentEncryptionKeySpec);
        }
    catch (GeneralSecurityException e)        {
            throw new OperatorException("cannot wrap key: " + e.getMessage(), e);
        }
    }

    static public func determineKeyEncAlg(key: SecretKey): AlgorithmIdentifier {
    return determineKeyEncAlg(key.getAlgorithm(), key.getEncoded().length * 8)
    }

}