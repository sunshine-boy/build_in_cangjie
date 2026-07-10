// JcaTlsSM2Signer.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsSM2Signer
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::spec::SM2ParameterSpec
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use bouncycastle::util::Strings
use std::io
use std::security

class JcaTlsSM2Signer {

    public func generateRawSignature(algorithm: SignatureAndHashAlgorithm, hash: Array<Int8>): Array<Int8> {
    throw Error()
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != SignatureScheme.sm2sig_sm3)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let sm2Spec: AlgorithmParameterSpec = SM2ParameterSpec(identifier)
    return crypto.createStreamSigner("SM3withSM2", sm2Spec, privateKey, true)
    }

}