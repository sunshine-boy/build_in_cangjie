// BcPBESecretKeyEncryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyEncryptorBuilder
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PGPDigestCalculator
use std::security

class BcPBESecretKeyEncryptorBuilder {

    public func setSecureRandom(random: SecureRandom): BcPBESecretKeyEncryptorBuilder {
    this.random = random
    return this
    }

    public func build(passPhrase: Array<Rune>): PBESecretKeyEncryptor {
    if (this.random == null)        {
            this.random = new SecureRandom() {
    }
    return new PBESecretKeyEncryptor(encAlgorithm, s2kDigestCalculator, s2kCount, this.random, passPhrase)        {
            private byte[] iv;

            public byte[] encryptKeyData(byte[] key, byte[] keyData, int keyOff, int keyLen)
                throws PGPException
            {
                return encryptKeyData(key, null, keyData, keyOff, keyLen);
            }

            public byte[] encryptKeyData(byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen)
                throws PGPException
            {
                try
                {
                    BlockCipher engine = BcImplProvider.createBlockCipher(this.encAlgorithm);

                    if (iv != null)
                    {    // to deal with V3 key encryption
                        this.iv = iv;
                    }
                    else
                    {
                        if (this.random == null)
                        {
                            this.random = Random();
                        }

                        this.iv = iv = new byte[engine.getBlockSize()];

                        this.random.nextBytes(iv);
                    }
                    return BcUtil.processBufferedBlockCipher(true, engine, key, iv, keyData, keyOff, keyLen);
                }
                catch (InvalidCipherTextException e)
                {
                    throw new PGPException("decryption failed: " + e.getMessage(), e);
                }
            }

            public byte[] getCipherIV()
            {
                return iv;
            }
        }
    }

    public func encryptKeyData(key: Array<Int8>, keyData: Array<Int8>, keyOff: Int64, keyLen: Int64): Array<Int8> {
    return encryptKeyData(key, null, keyData, keyOff, keyLen)
    }

    public func getCipherIV(): Array<Int8> {
    return iv
    }

}