// BcTlsDSASigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsDSASigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::DSA
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::signers::DSASigner
use bouncycastle::crypto::signers::HMacDSAKCalculator
use bouncycastle::tls::SignatureAlgorithm

class for {

    public func createDSAImpl(cryptoHashAlgorithm: Int64): DSA {
    return new DSASigner(new HMacDSAKCalculator(crypto.createDigest(cryptoHashAlgorithm)))
    }

    public func getSignatureAlgorithm(): Int16 {
    return SignatureAlgorithm.dsa
    }

}