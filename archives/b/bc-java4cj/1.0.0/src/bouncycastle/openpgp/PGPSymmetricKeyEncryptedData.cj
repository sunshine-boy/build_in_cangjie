// PGPSymmetricKeyEncryptedData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSymmetricKeyEncryptedData
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDataDecryptorFactory
use std::io

class PGPSymmetricKeyEncryptedData {

    public func createDecryptionStream(dataDecryptorFactory: PGPDataDecryptorFactory, sessionKey: PGPSessionKey): InputStream {
    // OpenPGP v5
    enPGP v5        if (encData instanceof AEADEncDataPacket)        {
            AEADEncDataPacket aeadData = (AEADEncDataPacket)encData;

            if (aeadData.getAlgorithm() != sessionKey.getAlgorithm())
            {
                throw new PGPException("session key and AEAD algorithm mismatch");
            }

            PGPDataDecryptor dataDecryptor = dataDecryptorFactory.createDataDecryptor(aeadData, sessionKey);
            InputStream encIn = getInputStream();

            return dataDecryptor.getInputStream(encIn);
        }
    else if (encData instanceof SymmetricEncIntegrityPacket)        {
            SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)encData;

            // OpenPGP v4 (SEIPD v1 with integrity protection)
            if (seipd.getVersion() == SymmetricEncIntegrityPacket.VERSION_1)
            {
                PGPDataDecryptor dataDecryptor = dataDecryptorFactory.createDataDecryptor(true,
                    sessionKey.getAlgorithm(), sessionKey.getKey());
                return getDataStream(true, dataDecryptor);
            }

            // OpenPGP v6 (AEAD with SEIPD v2)
            else if (seipd.getVersion() == SymmetricEncIntegrityPacket.VERSION_2)
            {
                PGPDataDecryptor dataDecryptor = dataDecryptorFactory.createDataDecryptor(seipd, sessionKey);
                return dataDecryptor.getInputStream(getInputStream());
            }

            // Unsupported
            else
            {
                throw new UnsupportedPacketVersionException("Unsupported SEIPD packet version: " + seipd.getVersion());
            }
        }
    // OpenPGP v3,v4 (SED without integrity protection)
    tection)        else        {
            PGPDataDecryptor dataDecryptor = dataDecryptorFactory.createDataDecryptor(false, sessionKey.getAlgorithm(), sessionKey.getKey());
            return getDataStream(false, dataDecryptor);
        }
    }

    public func getDataStream(withIntegrityPacket: Bool, dataDecryptor: PGPDataDecryptor): InputStream {
    try        {
            InputStream encIn = getInputStream();
            encIn.mark(dataDecryptor.getBlockSize() + 2); // iv + 2 octets checksum
            if (processSymmetricEncIntegrityPacketDataStream(withIntegrityPacket, dataDecryptor, encIn, isPublicKeyEncrypted()))
            {
                encIn.reset();
                throw new PGPDataValidationException("data check failed.");
            }

            return encStream;
        }
    catch (PGPException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PGPException("Exception creating cipher", e);
        }
    }

    public func isPublicKeyEncrypted(): Bool {
    return false
    }

}