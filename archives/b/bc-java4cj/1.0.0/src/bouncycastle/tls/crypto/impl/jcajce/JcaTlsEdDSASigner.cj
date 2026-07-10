// JcaTlsEdDSASigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsEdDSASigner
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::HashAlgorithm
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io
use std::security

class JcaTlsEdDSASigner {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    throw Error()
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null            || algorithm.getSignature() != algorithmType            || algorithm.getHash() != HashAlgorithm.Intrinsic)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    return crypto.createStreamSigner(algorithmName, null, privateKey, false)
    }

}