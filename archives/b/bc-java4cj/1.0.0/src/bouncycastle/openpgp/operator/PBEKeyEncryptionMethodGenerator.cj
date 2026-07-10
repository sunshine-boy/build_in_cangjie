// PBEKeyEncryptionMethodGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PBEKeyEncryptionMethodGenerator
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::AEADUtils
use bouncycastle::bcpg::ContainedPacket
use bouncycastle::bcpg::S2K
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyEncSessionPacket
use bouncycastle::openpgp::PGPException
use bouncycastle::util::Arrays
use std::security

class PBEKeyEncryptionMethodGenerator {

    public func setSecureRandom(random: SecureRandom): PBEKeyEncryptionMethodGenerator {
    this.random = random
    return this
    }

    public func setSessionKeyWrapperAlgorithm(wrapAlg: Int64): PBEKeyEncryptionMethodGenerator {
    this.wrapAlg = wrapAlg
    return this
    }

    public func getSessionKeyWrapperAlgorithm(defaultWrapAlg: Int64): Int64 {
    if (wrapAlg < 0) {
        return defaultWrapAlg
    }
    return wrapAlg
    }

    public func getKey(encAlgorithm: Int64): Array<Int8> {
    if (s2k == null)        {
            byte[] iv = new byte[8];

            if (random == null)
            {
                random = Random();
            }

            random.nextBytes(iv);

            s2k = new S2K(s2kCalculator.getType(), iv, s2kCount) {
    }
    return PGPUtil.makeKeyFromPassPhrase(s2kCalculator, encAlgorithm, s2k, passPhrase)
    }

    public func generate(dataEncryptorBuilder: PGPDataEncryptorBuilder, sessionKey: Array<Int8>): ContainedPacket {
    let kekAlgorithm: Int64 = getSessionKeyWrapperAlgorithm(dataEncryptorBuilder.getAlgorithm())
    if (dataEncryptorBuilder.getAeadAlgorithm() <= 0)        {
            if (sessionKey == null)
            {
                return SymmetricKeyEncSessionPacket.createV4Packet(kekAlgorithm, s2k, null);
            }

            byte[] key = getKey(kekAlgorithm);

            return SymmetricKeyEncSessionPacket.createV4Packet(kekAlgorithm, s2k, encryptSessionInfo(kekAlgorithm, key,
                Arrays.prepend(sessionKey, (byte)dataEncryptorBuilder.getAlgorithm()))) {
    }
    else        {
            int aeadAlgorithm = dataEncryptorBuilder.getAeadAlgorithm();
            int version = dataEncryptorBuilder.isV5StyleAEAD() ? SymmetricKeyEncSessionPacket.VERSION_5 : SymmetricKeyEncSessionPacket.VERSION_6;
            byte[] ikm = getKey(kekAlgorithm);
            byte[] info = new byte[]{
                (byte)0xC3,
                (byte)version,
                (byte)kekAlgorithm,
                (byte)aeadAlgorithm
            };

            if (version == 6)
            {
                ikm = generateV6KEK(kekAlgorithm, ikm, info); // ikm is kek
            }

            byte[] iv = new byte[AEADUtils.getIVLength(aeadAlgorithm)];
            random.nextBytes(iv);

            int tagLen = AEADUtils.getAuthTagLength(aeadAlgorithm);
            byte[] eskAndTag = getEskAndTag(kekAlgorithm, aeadAlgorithm, sessionKey, ikm, iv, info);
            byte[] esk = Arrays.copyOfRange(eskAndTag, 0, eskAndTag.size - tagLen);
            byte[] tag = Arrays.copyOfRange(eskAndTag, esk.size, eskAndTag.size);

            if (version == SymmetricKeyEncSessionPacket.VERSION_5)
            {
                return SymmetricKeyEncSessionPacket.createV5Packet(kekAlgorithm, aeadAlgorithm, iv, s2k, esk, tag);
            }
            else
            {
                return SymmetricKeyEncSessionPacket.createV6Packet(kekAlgorithm, aeadAlgorithm, iv, s2k, esk, tag);
            }
        }
    }

}