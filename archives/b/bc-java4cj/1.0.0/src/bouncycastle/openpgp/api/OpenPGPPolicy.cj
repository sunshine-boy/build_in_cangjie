// OpenPGPPolicy.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPPolicy
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::sig::NotationData
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSignature
use bouncycastle::openpgp::PGPSignatureSubpacketVector
use std::collection

class OpenPGPPolicy {

    public func isNotationKnown(notationName: String): Bool {
    return knownNotations.contains(notationName)
    }

    public func addKnownNotation(notationName: String) {
    this.knownNotations.append(notationName)
    }

}