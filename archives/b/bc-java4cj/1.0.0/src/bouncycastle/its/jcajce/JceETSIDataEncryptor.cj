// JceETSIDataEncryptor.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JceETSIDataEncryptor
// 模块: bouncycastle::its::jcajce

use bouncycastle::its::operator::ETSIDataEncryptor
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use javax::crypto::Cipher
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::security

class JceETSIDataEncryptor {

    public func encrypt(content: Array<Int8>): Array<Int8> {
    key = new byte[16]
    random.nextBytes(key)
    nonce = new byte[12]
    random.nextBytes(nonce)
    try        {
            SecretKey k = new SecretKeySpec(key, "AES");
            Cipher ccm = helper.createCipher("CCM");
            ccm.init(Cipher.ENCRYPT_MODE, k, ClassUtil.getGCMSpec(nonce, 128));
            return ccm.doFinal(content);
        }
    catch (Exception ex)        {
            throw new RuntimeException(ex.getMessage(), ex);
        }
    }

    public func getKey(): Array<Int8> {
    return key
    }

    public func getNonce(): Array<Int8> {
    return nonce
    }

    public func setRandom(random: SecureRandom): Builder {
    this.random = random
    return this
    }

    public func setProvider(provider: Provider): Builder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(): JceETSIDataEncryptor {
    if (random == null)            {
                random = new SecureRandom() {
    }
    return JceETSIDataEncryptor(random, helper)
    }

}