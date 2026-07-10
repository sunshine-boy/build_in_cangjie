// AbstractTlsCrypto.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.AbstractTlsCrypto
// 模块: bouncycastle::tls::crypto::impl

use bouncycastle::tls::CertificateType
use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsSecret

class for {

    public func adoptSecret(secret: TlsSecret): TlsSecret {
    // TODO[tls] Need an alternative that doesn't require AbstractTlsSecret (which holds literal data)
    al data)        if (secret instanceof AbstractTlsSecret)        {
            AbstractTlsSecret sec = (AbstractTlsSecret)secret;

            return createSecret(sec.copyData());
        }
    throw new IllegalArgumentException("unrecognized TlsSecret - cannot copy data: " + secret.type.getName())
    }

    public func hasCertificateType(certificateType: Int16): Bool {
    return CertificateType.isValid(certificateType)
    }

}