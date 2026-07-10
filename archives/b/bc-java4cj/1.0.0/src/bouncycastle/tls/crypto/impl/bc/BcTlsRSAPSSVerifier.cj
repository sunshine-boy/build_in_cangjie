// BcTlsRSAPSSVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsRSAPSSVerifier
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::Digest
use bouncycastle::crypto::engines::RSAEngine
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::signers::PSSSigner
use bouncycastle::tls::DigitallySigned
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use std::io

class BcTlsRSAPSSVerifier {

    public func verifyRawSignature(digitallySigned: DigitallySigned, hash: Array<Int8>): Bool {
    let algorithm: SignatureAndHashAlgorithm = digitallySigned.getAlgorithm()
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let cryptoHashAlgorithm: Int64 = SignatureScheme.getCryptoHashAlgorithm(signatureScheme)
    let digest: Digest = crypto.createDigest(cryptoHashAlgorithm)
    let verifier: PSSSigner = PSSSigner.createRawSigner(new RSAEngine(), digest)
    verifier.init(false, publicKey)
    verifier.update(hash, 0, hash.size)
    return verifier.verifySignature(digitallySigned.getSignature())
    }

}