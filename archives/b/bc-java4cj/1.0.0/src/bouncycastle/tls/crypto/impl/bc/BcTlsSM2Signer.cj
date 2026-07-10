// BcTlsSM2Signer.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsSM2Signer
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ParametersWithID
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::SM2Signer
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::SignatureScheme
use bouncycastle::tls::crypto::TlsStreamSigner
use bouncycastle::util::Strings

class BcTlsSM2Signer {

    public func getStreamSigner(algorithm: SignatureAndHashAlgorithm): TlsStreamSigner {
    if (algorithm == null || SignatureScheme.from(algorithm) != SignatureScheme.sm2sig_sm3)        {
            throw new IllegalStateException("Invalid algorithm: " + algorithm) {
    }
    let parametersWithRandom: ParametersWithRandom = new ParametersWithRandom(privateKey, crypto.getSecureRandom())
    let parametersWithID: ParametersWithID = ParametersWithID(parametersWithRandom, identifier)
    let signer: SM2Signer = SM2Signer()
    signer.init(true, parametersWithID)
    return BcTlsStreamSigner(signer)
    }

}