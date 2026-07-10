// BcTlsEd25519Signer.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsEd25519Signer
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::signers::Ed25519Signer
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsStreamSigner

class BcTlsEd25519Signer {

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != SignatureScheme.ed25519)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let signer: Ed25519Signer = Ed25519Signer()
    signer.init(true, privateKey)
    return BcTlsStreamSigner(signer)
    }

}