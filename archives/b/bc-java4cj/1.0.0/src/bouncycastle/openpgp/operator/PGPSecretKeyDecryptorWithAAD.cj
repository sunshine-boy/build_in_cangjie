// PGPSecretKeyDecryptorWithAAD.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PGPSecretKeyDecryptorWithAAD
// 模块: bouncycastle::openpgp::operator

use bouncycastle::openpgp::PGPException

class PGPSecretKeyDecryptorWithAAD {

    public func recoverKeyData(encAlgorithm: Int64, key: Array<Int8>, iv: Array<Int8>, keyData: Array<Int8>, keyOff: Int64, keyLen: Int64): Array<Int8> {
    return recoverKeyData(encAlgorithm, key, iv, null, keyData, keyOff, keyLen)
    }

}