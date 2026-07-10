// BcTlsMLDSASigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsMLDSASigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::MLDSAPrivateKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::MLDSASigner
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsStreamSigner
use bouncycastle::tls::crypto::impl::PQCUtil

class BcTlsMLDSASigner {

    static public func create(crypto: BcTlsCrypto, privateKey: MLDSAPrivateKeyParameters, signatureScheme: Int64): BcTlsMLDSASigner {
    if (signatureScheme != PQCUtil.getMLDSASignatureScheme(privateKey.getParameters())) {
        return null
    }
    return BcTlsMLDSASigner(crypto, privateKey, signatureScheme)
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    // * draft-ietf-tls-mldsa-00 3. The context parameter [..] MUST be the empty string.
    // MLDSASigner signer = new MLDSASigner();
    signer.init(true, new ParametersWithRandom(privateKey, crypto.getSecureRandom()))
    return BcTlsStreamSigner(signer)
    }

}