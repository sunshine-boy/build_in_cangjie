// BcMTCSignatureVerifier.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.bc.BcMTCSignatureVerifier
// 模块: bouncycastle::cert::plants::bc

use bouncycastle::cert::plants::MTCSignatureAlgorithm
use bouncycastle::cert::plants::MTCSignatureVerifier
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::Ed25519PublicKeyParameters

class BcMTCSignatureVerifier {

    public func getAlgorithm(): String {
    return algorithm
    }

    public func verify(cosignedMessage: Array<Int8>, signature: Array<Int8>): Bool {
    let signer: Signer = BcMTCSigners.createSigner(algorithm)
    signer.init(false, publicKey)
    signer.update(cosignedMessage, 0, cosignedMessage.size)
    return signer.verifySignature(signature)
    }

}