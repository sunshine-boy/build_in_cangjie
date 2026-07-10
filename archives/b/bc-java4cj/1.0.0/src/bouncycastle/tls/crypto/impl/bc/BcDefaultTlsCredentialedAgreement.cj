// BcDefaultTlsCredentialedAgreement.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcDefaultTlsCredentialedAgreement
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::tls::Certificate
use bouncycastle::tls::TlsCredentialedAgreement
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsSecret
use std::io

class generating {

    public func getCertificate(): Certificate {
    return agreementCredentials.getCertificate()
    }

    public func generateAgreement(peerCertificate: TlsCertificate): TlsSecret {
    return agreementCredentials.generateAgreement(peerCertificate)
    }

}