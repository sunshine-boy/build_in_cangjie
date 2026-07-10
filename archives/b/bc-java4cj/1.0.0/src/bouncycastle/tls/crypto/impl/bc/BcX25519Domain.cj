// BcX25519Domain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcX25519Domain
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsECDomain

class BcX25519Domain {

    public func createECDH(): TlsAgreement {
    return BcX25519(crypto)
    }

}