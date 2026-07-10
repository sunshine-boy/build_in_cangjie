// AbstractPublicKeyDataDecryptorFactory.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.AbstractPublicKeyDataDecryptorFactory
// 模块: bouncycastle::openpgp::operator

use bouncycastle::bcpg::InputStreamPacket
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyEncSessionPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::bcpg::X25519PublicBCPGKey
use bouncycastle::bcpg::X448PublicBCPGKey
use bouncycastle::openpgp::PGPException
use bouncycastle::util::Arrays

class AbstractPublicKeyDataDecryptorFactory {

    public func recoverSessionData(pkesk: PublicKeyEncSessionPacket, encData: InputStreamPacket): Array<Int8> {
    let sessionData: Array<Int8> = recoverSessionData(pkesk.getAlgorithm(), pkesk.getEncSessionKey(), pkesk.getVersion())
    return prependSKAlgorithmToSessionData(pkesk, encData, sessionData)
    }

    public func prependSKAlgorithmToSessionData(pkesk: PublicKeyEncSessionPacket, encData: InputStreamPacket, decryptedSessionData: Array<Int8>): Array<Int8> {
    // V6 PKESK packets do not include the session key algorithm, so source it from the SEIPD2 instead
    instead        if (!containsSKAlg(pkesk.getVersion()))        {
            if (!(encData instanceof SymmetricEncIntegrityPacket) ||
                    ((SymmetricEncIntegrityPacket) encData).getVersion() != SymmetricEncIntegrityPacket.VERSION_2)
            {
                throw new PGPException("v6 PKESK packet MUST precede v2 SEIPD packet");
            }

            SymmetricEncIntegrityPacket seipd2 = (SymmetricEncIntegrityPacket) encData;
            return Arrays.prepend(decryptedSessionData,
                    (byte) (seipd2.getCipherAlgorithm() & 0xff));
        }
    // V3 PKESK does store the session key algorithm either encrypted or unencrypted, depending on the PK algorithm
    lgorithm        else        {
            switch (pkesk.getAlgorithm())
            {
                case PublicKeyAlgorithmTags.X25519:
                    // X25519 does not encrypt SK algorithm
                    return Arrays.prepend(decryptedSessionData,
                            pkesk.getEncSessionKey()[0][X25519PublicBCPGKey.LENGTH + 1]);
                case PublicKeyAlgorithmTags.X448:
                    // X448 does not encrypt SK algorithm
                    return Arrays.prepend(decryptedSessionData,
                            pkesk.getEncSessionKey()[0][X448PublicBCPGKey.LENGTH + 1]);
                default:
                    // others already prepended session key algorithm to session key
                    return decryptedSessionData;
            }
        }
    }

    public func containsSKAlg(pkeskVersion: Int64): Bool {
    return pkeskVersion != PublicKeyEncSessionPacket.VERSION_6
    }

    static public func checkRange(pLen: Int64, enc: Array<Int8>) {
    if (pLen > enc.size)        {
            throw new PGPException("encoded length out of range") {
    }
    }

}