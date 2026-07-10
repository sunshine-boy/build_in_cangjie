// DefaultTlsCredentialedSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.DefaultTlsCredentialedSigner
// 模块: bouncycastle::tls

use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsSigner
use bouncycastle::tls::crypto::TlsStreamSigner
use bouncycastle::tls::crypto::impl::TlsImplUtils
use std::io

class for {

    public func getCertificate(): Certificate {
    return certificate
    }

    public func generateRawSignature(hash: Array<Int8>): Array<Int8> {
    return signer.generateRawSignature(getEffectiveAlgorithm(), hash)
    }

    public func getSignatureAndHashAlgorithm(): SignatureAndHashAlgorithm {
    return signatureAndHashAlgorithm
    }

    public func getStreamSigner(): TlsStreamSigner {
    return signer.getStreamSigner(getEffectiveAlgorithm())
    }

    public func getEffectiveAlgorithm(): SignatureAndHashAlgorithm {
    var algorithm: SignatureAndHashAlgorithm? = null
    if (TlsImplUtils.isTLSv12(cryptoParams))        {
            algorithm = getSignatureAndHashAlgorithm();
            if (algorithm == null)
            {
                throw new IllegalStateException("'signatureAndHashAlgorithm' cannot be null for (D)TLS 1.2+") {
        ;
            }
    }
    return algorithm
    }

}