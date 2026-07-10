// PGPPBEEncryptedData.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPPBEEncryptedData
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyEncSessionPacket
use bouncycastle::openpgp::operator::PBEDataDecryptorFactory
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::util::io::TeeInputStream
use std::io

class PGPPBEEncryptedData {

    public func getInputStream(): InputStream {
    return encData.getInputStream()
    }

    public func getSymmetricAlgorithm(dataDecryptorFactory: PBEDataDecryptorFactory): Int64 {
    let key: Array<Int8> = dataDecryptorFactory.makeKeyFromPassPhrase(keyData.getEncAlgorithm(), keyData.getS2K())
    let sessionData: Array<Int8> = dataDecryptorFactory.recoverSessionData(keyData.getEncAlgorithm(), key, keyData.getSecKeyData())
    return sessionData[0]
    }

    public func getDataStream(dataDecryptorFactory: PBEDataDecryptorFactory): InputStream {
    try        {
            int          keyAlgorithm = keyData.getEncAlgorithm();
            byte[]       key = dataDecryptorFactory.makeKeyFromPassPhrase(keyAlgorithm, keyData.getS2K());
            boolean      withIntegrityPacket = encData instanceof SymmetricEncIntegrityPacket;

            byte[]       sessionData = dataDecryptorFactory.recoverSessionData(keyData.getEncAlgorithm(), key, keyData.getSecKeyData());
            byte[]       sessionKey = new byte[sessionData.size - 1];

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


            // Note: the oracle attack on "quick check" bytes is not deemed
            // a security risk for PBE (see PGPPublicKeyEncryptedData)

            boolean repeatCheckPassed = iv[iv.size - 2] == (byte) v1
                    && iv[iv.size - 1] == (byte) v2;

            // Note: some versions of PGP appear to produce 0 for the extra
            // bytes rather than repeating the two previous bytes
            boolean zeroesCheckPassed = v1 == 0 && v2 == 0;

            if (!repeatCheckPassed && !zeroesCheckPassed)
            {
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

}