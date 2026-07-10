// PGPKeyRingGenerator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPKeyRingGenerator
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::PublicSubkeyPacket
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculator
use std::collection

class will {

    public func addSubKey(keyPair: PGPKeyPair) {
    addSubKey(keyPair, hashedPcks, unhashedPcks)
    }

    public func generateSecretKeyRing(): PGPSecretKeyRing {
    return PGPSecretKeyRing(keys)
    }

    public func generatePublicKeyRing(): PGPPublicKeyRing {
    let it: Iterator = keys.iterator()
    let pubKeys: Array = Array()
    pubKeys.append(((PGPSecretKey)it.next()).getPublicKey())
    while (it.hasNext())        {
            PGPPublicKey k = new PGPPublicKey(((PGPSecretKey)it.next()).getPublicKey());
            
            k.publicPk = new PublicSubkeyPacket(k.getAlgorithm(), k.getCreationTime(), k.publicPk.getKey());
            
            pubKeys.add(k) {
    }
    return PGPPublicKeyRing(pubKeys)
    }

}