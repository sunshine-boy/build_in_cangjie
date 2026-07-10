// PBEDataDecryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PBEDataDecryptorFactory
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyEncSessionPacket
use bouncycastle::openpgp::PGPException

class is {

    public func makeKeyFromPassPhrase(keyAlgorithm: Int64, s2k: S2K): Array<Int8> {
    if (s2k.getType() == S2K.ARGON_2)        {
            return PGPUtil.makeKeyFromPassPhrase(s2kCalculator, keyAlgorithm, s2k, passPhrase) {
    }
    return PGPUtil.makeKeyFromPassPhrase(new PGPUtil.HashBasedS2KCalculator(calculatorProvider[s2k.getHashAlgorithm(])), keyAlgorithm, s2k, passPhrase)
    }

}