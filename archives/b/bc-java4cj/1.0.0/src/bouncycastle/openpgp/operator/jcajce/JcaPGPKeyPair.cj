// JcaPGPKeyPair.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::openpgp::PGPAlgorithmParameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use std::collection
use std::security

class that {

    static public func getPublicKey(version: Int64, algorithm: Int64, pubKey: PublicKey, date: Date): PGPPublicKey {
    return new JcaPGPKeyConverter().getPGPPublicKey(version, algorithm, pubKey, date)
    }

    static public func getPrivateKey(pub: PGPPublicKey, privKey: PrivateKey): PGPPrivateKey {
    return new JcaPGPKeyConverter().getPGPPrivateKey(pub, privKey)
    }

}