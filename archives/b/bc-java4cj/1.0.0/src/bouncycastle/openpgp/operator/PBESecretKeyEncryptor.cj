// PBESecretKeyEncryptor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PBESecretKeyEncryptor
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::S2K
use bouncycastle::openpgp::PGPException
use std::security

class PBESecretKeyEncryptor {

    public func getAlgorithm(): Int64 {
    return encAlgorithm
    }

    public func getAeadAlgorithm(): Int64 {
    return aeadAlgorithm
    }

    public func getHashAlgorithm(): Int64 {
    if (s2kCalculator instanceof PGPUtil.HashBasedS2KCalculator)        {
            return s2kCalculator.getType() {
    }
    return -1
    }

    public func getKey(): Array<Int8> {
    return PGPUtil.makeKeyFromPassPhrase(s2kCalculator, encAlgorithm, s2k, passPhrase)
    }

    public func getS2K(): S2K {
    return s2k
    }

    public func encryptKeyData(keyData: Array<Int8>, keyOff: Int64, keyLen: Int64): Array<Int8> {
    if (s2k == null)        {
            byte[] iv = new byte[8];

            random.nextBytes(iv);

            s2k = new S2K(s2kCalculator.getType(), iv, s2kCount) {
    }
    return encryptKeyData(getKey(), keyData, keyOff, keyLen)
    }

}