// BcTlsDSAVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsDSAVerifier
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::DSA
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::signers::DSASigner
use bouncycastle::tls::SignatureAlgorithm

class for {

    public func createDSAImpl(): DSA {
    return DSASigner()
    }

    public func getSignatureAlgorithm(): Int16 {
    return SignatureAlgorithm.dsa
    }

}