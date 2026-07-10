// BcTlsECDSAVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsECDSAVerifier
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::DSA
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::signers::ECDSASigner
use bouncycastle::tls::SignatureAlgorithm

class for {

    public func createDSAImpl(): DSA {
    return ECDSASigner()
    }

    public func getSignatureAlgorithm(): Int16 {
    return SignatureAlgorithm.ecdsa
    }

}