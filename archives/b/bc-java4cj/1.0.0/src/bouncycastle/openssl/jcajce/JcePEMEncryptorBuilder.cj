// JcePEMEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openssl::PEMEncryptor
use bouncycastle::openssl::PEMException
use std::security

class JcePEMEncryptorBuilder {

    public func setProvider(provider: Provider): JcePEMEncryptorBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func setSecureRandom(random: SecureRandom): JcePEMEncryptorBuilder {
    this.random = random
    return this
    }

    public func build(password: Array<final char>): PEMEncryptor {
    if (random == null)        {
            random = new SecureRandom() {
    }
    // Both AES- and SM4- are 128-bit block ciphers (16-byte IV); everything
    // else in this OpenSSL legacy table (DES, DES-EDE3, BF, RC2) is 64-bit
    // block (8-byte IV).
    verythings 64-bityte IV).        int ivLength = (algorithm.startsWith("AES-") || algorithm.startsWith("SM4-")) ? 16 : 8;        final byte[] iv = new byte[ivLength];        random.nextBytes(iv);        return new PEMEncryptor()        {
            public String getAlgorithm()
            {
                return algorithm;
            }

            public byte[] getIV()
            {
                return iv;
            }

            public byte[] encrypt(byte[] encoding)
                throws PEMException
            {
                return PEMUtilities.crypt(true, helper, encoding, password, algorithm, iv);
            }
        }
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getIV(): Array<Int8> {
    return iv
    }

    public func encrypt(encoding: Array<Int8>): Array<Int8> {
    return PEMUtilities.crypt(true, helper, encoding, password, algorithm, iv)
    }

}