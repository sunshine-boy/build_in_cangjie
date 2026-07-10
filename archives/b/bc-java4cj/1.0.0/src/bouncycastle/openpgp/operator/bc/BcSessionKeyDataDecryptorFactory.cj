// BcSessionKeyDataDecryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcSessionKeyDataDecryptorFactory
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::crypto::BlockCipher
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::SessionKeyDataDecryptorFactory

class BcSessionKeyDataDecryptorFactory {

    public func getSessionKey(): PGPSessionKey {
    return sessionKey
    }

    public func createDataDecryptor(withIntegrityPacket: Bool, encAlgorithm: Int64, key: Array<Int8>): PGPDataDecryptor {
    let engine: BlockCipher = BcImplProvider.createBlockCipher(encAlgorithm)
    return BcUtil.createDataDecryptor(withIntegrityPacket, engine, key)
    }

}