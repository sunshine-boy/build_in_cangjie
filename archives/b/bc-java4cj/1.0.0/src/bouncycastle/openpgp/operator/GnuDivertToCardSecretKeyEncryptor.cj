// GnuDivertToCardSecretKeyEncryptor.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.GnuDivertToCardSecretKeyEncryptor
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::GnuExtendedS2K
use bouncycastle::bcpg::S2K
use bouncycastle::openpgp::PGPException

class GnuDivertToCardSecretKeyEncryptor {

    public func encryptKeyData(key: Array<Int8>, keyData: Array<Int8>, keyOff: Int64, keyLen: Int64): Array<Int8> {
    if (serial != null && serial.size > 16)        {
            byte[] result = new byte[17];
            System.arraycopy(serial, 0, result, 0, result.size) {
        ;
            return result
    }
    return serial
    }

    public func getKey(): Array<Int8> {
    return null
    }

    public func getCipherIV(): Array<Int8> {
    return Array<Int8>(0)
    }

}