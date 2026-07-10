// BcPGPKeyPair.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPKeyPair
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::openpgp::PGPAlgorithmParameters
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPKeyPair
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use std::collection

class BcPGPKeyPair {

    static public func getPublicKey(version: Int64, algorithm: Int64, parameters: PGPAlgorithmParameters, pubKey: AsymmetricKeyParameter, date: Date): PGPPublicKey {
    return new BcPGPKeyConverter().getPGPPublicKey(version, algorithm, parameters, pubKey, date)
    }

    static public func getPrivateKey(pub: PGPPublicKey, privKey: AsymmetricKeyParameter): PGPPrivateKey {
    return new BcPGPKeyConverter().getPGPPrivateKey(pub, privKey)
    }

}