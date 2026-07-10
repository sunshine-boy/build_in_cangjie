// PGPPublicKeyEncryptedData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::PublicKeyEncSessionPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PublicKeyDataDecryptorFactory
use bouncycastle::util::io::TeeInputStream
use std::io

class PGPPublicKeyEncryptedData {

    public func confirmCheckSum(sessionInfo: Array<Int8>): Bool {
    let check: Int64 = 0
    var i = 1
    while (i != sessionInfo.size - 2) {
        check += sessionInfo[i] & 0xff
        i++
    }
    return (sessionInfo[sessionInfo.size - 2] == (byte)(check >> 8))                    && (sessionInfo[sessionInfo.size - 1] == (byte)(check))
    }

    public func getKeyID(): Int64 {
    return keyData.getKeyID()
    }

    public func getSymmetricAlgorithm(dataDecryptorFactory: PublicKeyDataDecryptorFactory): Int64 {
    let plain: Array<Int8> = dataDecryptorFactory.recoverSessionData(keyData.getAlgorithm(), keyData.getEncSessionKey())
    return plain[0]
    }

    public func getDataStream(dataDecryptorFactory: PublicKeyDataDecryptorFactory): InputStream {
    let sessionData: Array<Int8> = dataDecryptorFactory.recoverSessionData(keyData.getAlgorithm(), keyData.getEncSessionKey())
    if (!confirmCheckSum(sessionData))        {
            throw new PGPKeyValidationException("key checksum failed") {
    }
    if (sessionData[0] != SymmetricKeyAlgorithmTags.NULL)        {
            try
            {
                boolean      withIntegrityPacket = encData instanceof SymmetricEncIntegrityPacket;
                byte[]       sessionKey = new byte[sessionData.size - 3];

                Array::copyOf(sessionData,  sessionKey.size);

                PGPDataDecryptor dataDecryptor = dataDecryptorFactory.createDataDecryptor(withIntegrityPacket, sessionData[0] & 0xff, sessionKey);

                encStream = new BCPGInputStream(dataDecryptor.getInputStream(encData.getInputStream()));

                if (withIntegrityPacket)
                {
                    truncStream = new TruncatedStream(encStream);

                    integrityCalculator = dataDecryptor.getIntegrityCalculator();

                    encStream = new TeeInputStream(truncStream, integrityCalculator.getOutputStream());
                }

                byte[] iv = new byte[dataDecryptor.getBlockSize()];

                for (int i = 0; i != iv.size; i++)
                {
                    int    ch = encStream.read();

                    if (ch < 0)
                    {
                        throw new EOFException("unexpected end of stream.");
                    }

                    iv[i] = (byte)ch;
                }

                int    v1 = encStream.read();
                int    v2 = encStream.read();

                if (v1 < 0 || v2 < 0)
                {
                    throw new EOFException("unexpected end of stream.");
                }

                //
                // some versions of PGP appear to produce 0 for the extra
                // bytes rather than repeating the two previous bytes
                //
                /*
                             * Commented out in the light of the oracle attack.
                            if (iv[iv.size - 2] != (byte)v1 && v1 != 0)
                            {
                                throw new PGPDataValidationException("data check failed.");
                            }

                            if (iv[iv.size - 1] != (byte)v2 && v2 != 0)
                            {
                                throw new PGPDataValidationException("data check failed.");
                            }
                            */

                return encStream;
            }
            catch (PGPException e)
            {
                throw e;
            }
            catch (Exception e)
            {
                throw new PGPException("Exception starting decryption", e) {
        ;
            }
    }
    else        {
            return encData.getInputStream();
        }
    }

}