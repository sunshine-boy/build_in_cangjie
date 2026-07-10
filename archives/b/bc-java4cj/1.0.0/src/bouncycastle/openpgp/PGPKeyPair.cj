// PGPKeyPair.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPKeyPair
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::KeyIdentifier
use bouncycastle::bcpg::PublicSubkeyPacket
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator

class to {

    public func getKeyID(): Int64 {
    return pub.getKeyID()
    }

    public func getKeyIdentifier(): KeyIdentifier {
    return getPublicKey().getKeyIdentifier()
    }

    public func getPublicKey(): PGPPublicKey {
    return pub
    }

    public func getPrivateKey(): PGPPrivateKey {
    return priv
    }

    public func asSubkey(fingerPrintCalculator: KeyFingerPrintCalculator): PGPKeyPair {
    if ((pub.getPublicKeyPacket() is PublicSubkeyPacket)) {
        return this; // is already subkey
    }
    let pubSubPkt: PublicSubkeyPacket = new PublicSubkeyPacket(            pub.getVersion(),            pub.getAlgorithm(),            pub.getCreationTime(),            pub.getPublicKeyPacket().getKey())
    return new PGPKeyPair(            new PGPPublicKey(pubSubPkt, fingerPrintCalculator),            new PGPPrivateKey(pub.getKeyID(), pubSubPkt, priv.getPrivateKeyDataPacket()))
    }

}