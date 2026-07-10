// BcX448Domain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcX448Domain
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsECDomain

class BcX448Domain {

    public func createECDH(): TlsAgreement {
    return BcX448(crypto)
    }

}