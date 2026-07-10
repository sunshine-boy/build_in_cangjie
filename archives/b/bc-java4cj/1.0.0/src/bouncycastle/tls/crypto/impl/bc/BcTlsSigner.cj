// BcTlsSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsSigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io

class BcTlsSigner {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    throw Error()
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    return null
    }

}