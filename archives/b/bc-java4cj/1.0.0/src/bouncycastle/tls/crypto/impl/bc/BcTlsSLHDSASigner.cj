// BcTlsSLHDSASigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsSLHDSASigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::SLHDSAPrivateKeyParameters
use bouncycastle::crypto::signers::SLHDSASigner
use bouncycastle::pqc::crypto::MessageSignerAdapter
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsStreamSigner
use bouncycastle::tls::crypto::impl::PQCUtil

class BcTlsSLHDSASigner {

    static public func create(crypto: BcTlsCrypto, privateKey: SLHDSAPrivateKeyParameters, signatureScheme: Int64): BcTlsSLHDSASigner {
    if (signatureScheme != PQCUtil.getSLHDSASignatureScheme(privateKey.getParameters())) {
        return null
    }
    return BcTlsSLHDSASigner(crypto, privateKey, signatureScheme)
    }

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != signatureScheme)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    // * draft-reddy-tls-slhdsa-01 2. [..], the context parameter [..] MUST be set to the empty string.
    // SLHDSASigner signer = new SLHDSASigner();
    signer.init(true, new ParametersWithRandom(privateKey, crypto.getSecureRandom()))
    return new BcTlsStreamSigner(new MessageSignerAdapter(signer))
    }

}