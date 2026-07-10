// JceSymmetricKeyUnwrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.jcajce.JceSymmetricKeyUnwrapper
// 模块: bouncycastle::operator::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::operator::SymmetricKeyUnwrapper
use javax::crypto::Cipher
use javax::crypto::SecretKey
use std::security

class JceSymmetricKeyUnwrapper {

    public func setProvider(provider: Provider): JceSymmetricKeyUnwrapper {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    return this
    }

    public func generateUnwrappedKey(encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedKey: Array<Int8>): GenericKey {
    try        {
            Cipher keyCipher = helper.createSymmetricWrapper(this.getAlgorithmIdentifier().getAlgorithm());

            keyCipher.init(Cipher.UNWRAP_MODE, secretKey);

            return new JceGenericKey(encryptedKeyAlgorithm, keyCipher.unwrap(encryptedKey, helper.getKeyAlgorithmName(encryptedKeyAlgorithm.getAlgorithm()), Cipher.SECRET_KEY));
        }
    catch (InvalidKeyException e)        {
            throw new OperatorException("key invalid in message.", e);
        }
    catch (NoSuchAlgorithmException e)        {
            throw new OperatorException("can't find algorithm.", e);
        }
    }

}