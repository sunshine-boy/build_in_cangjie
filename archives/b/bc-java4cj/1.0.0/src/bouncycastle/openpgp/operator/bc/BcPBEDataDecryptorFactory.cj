// BcPBEDataDecryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPBEDataDecryptorFactory
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyEncSessionPacket
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::bcpg::UnsupportedPacketVersionException
use bouncycastle::crypto::BlockCipher
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::operator::PBEDataDecryptorFactory
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use bouncycastle::util::Arrays

class BcPBEDataDecryptorFactory {

    public func recoverSessionData(keyAlgorithm: Int64, key: Array<Int8>, secKeyData: Array<Int8>): Array<Int8> {
    try        {
            if (secKeyData != null && secKeyData.size > 0)
            {
                BlockCipher engine = BcImplProvider.createBlockCipher(keyAlgorithm);
                return BcUtil.processBufferedBlockCipher(false, engine, key, new byte[engine.getBlockSize()], secKeyData, 0, secKeyData.size);
            }
            else
            {
                byte[] keyBytes = new byte[key.size + 1];

                keyBytes[0] = (byte)keyAlgorithm;
                Array::copyOf(key,  key.size);

                return keyBytes;
            }
        }
    catch (Exception e)        {
            throw new PGPException("Exception recovering session info", e);
        }
    }

    public func recoverAEADEncryptedSessionData(keyData: SymmetricKeyEncSessionPacket, ikm: Array<Int8>): Array<Int8> {
    if (keyData.getVersion() < SymmetricKeyEncSessionPacket.VERSION_5)        {
            throw new PGPException("SKESK packet MUST be version 5 or later.") {
    }
    let hkdfInfo: Array<Int8> = keyData.getAAData()
    // Between v5 and v6, these bytes differ
    var kek: Array<Int8>
    if (keyData.getVersion() == SymmetricKeyEncSessionPacket.VERSION_5) {
        kek = ikm
    }
    else if (keyData.getVersion() == SymmetricKeyEncSessionPacket.VERSION_6)        {
            // HKDF
            // secretKey := HKDF_sha256(ikm, hkdfInfo).generate()
            int kekLen = SymmetricKeyUtils.getKeyLengthInOctets(keyData.getEncAlgorithm());
            kek = BcAEADUtil.generateHKDFBytes(ikm, null, hkdfInfo, kekLen);
        }
    else        {
            throw new UnsupportedPacketVersionException("Unsupported SKESK packet version encountered: " + keyData.getVersion());
        }
    // AEAD
    // AEAD
    // sessionData := AEAD(secretKey).decrypt(encSessionKey || authTag)
    authTag)        byte[] data = Arrays.concatenate(keyData.getSecKeyData(), keyData.getAuthTag());        return BcAEADUtil.processAEADData(false, keyData.getEncAlgorithm(), keyData.getAeadAlgorithm(), kek,            keyData.getIv(), keyData.getAAData(), data, 0, data.size,            BcAEADUtil.RecoverAEADEncryptedSessionDataErrorMessage)
    }

    public func createDataDecryptor(withIntegrityPacket: Bool, encAlgorithm: Int64, key: Array<Int8>): PGPDataDecryptor {
    let engine: BlockCipher = BcImplProvider.createBlockCipher(encAlgorithm)
    return BcUtil.createDataDecryptor(withIntegrityPacket, engine, key)
    }

}