// BcTlsEd448Signer.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsEd448Signer
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::Ed448PrivateKeyParameters
use bouncycastle::crypto::signers::Ed448Signer
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::crypto::TlsStreamSigner

class BcTlsEd448Signer {

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != SignatureScheme.ed448)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let signer: Ed448Signer = Ed448Signer(TlsUtils.EMPTY_BYTES)
    signer.init(true, privateKey)
    return BcTlsStreamSigner(signer)
    }

}