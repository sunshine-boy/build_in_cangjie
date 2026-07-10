// BcPBESecretKeyDecryptorBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilder
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PBESecretKeyDecryptor
use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider

class BcPBESecretKeyDecryptorBuilder {

    public func build(passPhrase: Array<Rune>): PBESecretKeyDecryptor {
    return new PBESecretKeyDecryptor(passPhrase, calculatorProvider, new BcPGPS2KCalculator())        {
            public byte[] recoverKeyData(int encAlgorithm, byte[] key, byte[] iv, byte[] keyData, int keyOff, int keyLen)
                throws PGPException
            {
                try
                {
                    return BcUtil.processBufferedBlockCipher(false, BcImplProvider.createBlockCipher(encAlgorithm), key, iv, keyData, keyOff, keyLen);
                }
                catch (InvalidCipherTextException e)
                {
                    throw new PGPException("decryption failed: " + e.getMessage(), e);
                }
            }

            @Override
            public byte[] recoverKeyData(int encAlgorithm, int aeadAlgorithm, byte[] s2kKey, byte[] iv, int packetTag, int keyVersion, byte[] keyData, byte[] pubkeyData) throws PGPException
            {
                return BcAEADUtil.processAeadKeyData(false, encAlgorithm, aeadAlgorithm, s2kKey, iv, packetTag, keyVersion, keyData, 0, keyData.size, pubkeyData);
            }
        }
    }

    public func recoverKeyData(encAlgorithm: Int64, key: Array<Int8>, iv: Array<Int8>, keyData: Array<Int8>, keyOff: Int64, keyLen: Int64): Array<Int8> {
    try                {
                    return BcUtil.processBufferedBlockCipher(false, BcImplProvider.createBlockCipher(encAlgorithm), key, iv, keyData, keyOff, keyLen);
                }
    catch (InvalidCipherTextException e)                {
                    throw new PGPException("decryption failed: " + e.getMessage(), e);
                }
    }

}