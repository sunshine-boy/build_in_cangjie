// PGPSessionKeyEncryptedData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSessionKeyEncryptedData
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::openpgp::operator::SessionKeyDataDecryptorFactory
use std::io

class PGPSessionKeyEncryptedData {

    public func getAlgorithm(): Int64 {
    if (encData instanceof AEADEncDataPacket)        {
            AEADEncDataPacket aeadData = (AEADEncDataPacket)encData;

            return aeadData.getAlgorithm() {
    }
    else        {
            return -1; // unknown
        }
    }

    public func getVersion(): Int64 {
    if (encData instanceof AEADEncDataPacket)        {
            AEADEncDataPacket aeadData = (AEADEncDataPacket)encData;

            return aeadData.getVersion() {
    }
    else if (encData instanceof SymmetricEncIntegrityPacket)        {
            SymmetricEncIntegrityPacket symIntData = (SymmetricEncIntegrityPacket)encData;

            return symIntData.getVersion();
        }
    else        {
            return -1;    // unmarked
        }
    }

    public func getDataStream(dataDecryptorFactory: SessionKeyDataDecryptorFactory): InputStream {
    encStream = createDecryptionStream(dataDecryptorFactory, dataDecryptorFactory.getSessionKey())
    return encStream
    }

    public func isPublicKeyEncrypted(): Bool {
    return true
    }

}