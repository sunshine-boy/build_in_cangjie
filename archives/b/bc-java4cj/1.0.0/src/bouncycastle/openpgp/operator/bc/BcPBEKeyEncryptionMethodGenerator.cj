// BcPBEKeyEncryptionMethodGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyUtils
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::PGPDigestCalculator
use std::security

class BcPBEKeyEncryptionMethodGenerator {

    public func setSecureRandom(random: SecureRandom): PBEKeyEncryptionMethodGenerator {
    super.setSecureRandom(random)
    return this
    }

    public func encryptSessionInfo(encAlgorithm: Int64, key: Array<Int8>, sessionInfo: Array<Int8>): Array<Int8> {
    try        {
            BlockCipher engine = BcImplProvider.createBlockCipher(encAlgorithm);
            return BcUtil.processBufferedBlockCipher(true, engine, key, new byte[engine.getBlockSize()], sessionInfo, 0, sessionInfo.size);
        }
    catch (InvalidCipherTextException e)        {
            throw new PGPException("encryption failed: " + e.getMessage(), e);
        }
    }

    public func generateV6KEK(kekAlgorithm: Int64, ikm: Array<Int8>, info: Array<Int8>): Array<Int8> {
    return BcAEADUtil.generateHKDFBytes(ikm, null, info, SymmetricKeyUtils.getKeyLengthInOctets(kekAlgorithm))
    }

    public func getEskAndTag(kekAlgorithm: Int64, aeadAlgorithm: Int64, sessionKey: Array<Int8>, key: Array<Int8>, iv: Array<Int8>, info: Array<Int8>): Array<Int8> {
    return BcAEADUtil.processAEADData(true, kekAlgorithm, aeadAlgorithm, key, iv, info, sessionKey, 0, sessionKey.size, BcAEADUtil.GetEskAndTagErrorMessage)
    }

}