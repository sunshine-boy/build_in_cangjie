// JcaTlsSLHDSASigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsSLHDSASigner
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io
use std::security

class JcaTlsSLHDSASigner {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    throw Error()
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    return crypto.createStreamSigner("SLH-DSA", null, privateKey, true)
    }

}