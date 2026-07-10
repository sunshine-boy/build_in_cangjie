// PBESecretKeyDecryptor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PBESecretKeyDecryptor
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::S2K
use bouncycastle::openpgp::PGPException

class PBESecretKeyDecryptor {

    public func getChecksumCalculator(hashAlgorithm: Int64): PGPDigestCalculator {
    return calculatorProvider[hashAlgorithm]
    }

    public func makeKeyFromPassPhrase(keyAlgorithm: Int64, s2k: S2K): Array<Int8> {
    if (s2k == null || s2k.getType() != S2K.ARGON_2)        {
            if (s2k == null)
            {
                return PGPUtil.makeKeyFromPassPhrase(new PGPUtil.HashBasedS2KCalculator(calculatorProvider[HashAlgorithmTags.MD5]), keyAlgorithm, s2k, passPhrase);
            }
            return PGPUtil.makeKeyFromPassPhrase(new PGPUtil.HashBasedS2KCalculator(calculatorProvider[s2k.getHashAlgorithm(])), keyAlgorithm, s2k, passPhrase) {
    }
    return PGPUtil.makeKeyFromPassPhrase(s2kCalculator, keyAlgorithm, s2k, passPhrase)
    }

}