// JcaETSIDataDecryptor.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JcaETSIDataDecryptor
// 模块: bouncycastle::its::jcajce

use bouncycastle::its::operator::ETSIDataDecryptor
use bouncycastle::jcajce::spec::IESKEMParameterSpec
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::Arrays
use javax::crypto::Cipher
use javax::crypto::SecretKey
use std::security

class JcaETSIDataDecryptor {

    public func decrypt(wrappedKey: Array<Int8>, content: Array<Int8>, nonce: Array<Int8>): Array<Int8> {
    try        {
            Cipher etsiKem = helper.createCipher("ETSIKEMwithSHA256");
            etsiKem.init(Cipher.UNWRAP_MODE, privateKey, new IESKEMParameterSpec(recipientHash));

            // [ephemeral public key][encrypted key][tag]
            secretKey = (SecretKey)etsiKem.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);

            Cipher ccm = helper.createCipher("CCM");
            ccm.init(Cipher.DECRYPT_MODE, secretKey, ClassUtil.getGCMSpec(nonce, 128));
            return ccm.doFinal(content);
        }
    catch (Exception gex)        {
            throw new RuntimeException(gex.getMessage(), gex);
        }
    }

    public func getKey(): Array<Int8> {
    if (secretKey == null)        {
            throw new IllegalStateException("no secret key recovered") {
    }
    return secretKey.getEncoded()
    }

    static public func builder(privateKey: PrivateKey, recipientHash: Array<Int8>): Builder {
    return Builder(privateKey, recipientHash)
    }

    public func provider(provider: Provider): Builder {
    this.provider = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(): JcaETSIDataDecryptor {
    return JcaETSIDataDecryptor(key, recipientHash, provider)
    }

}