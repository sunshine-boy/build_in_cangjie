// JcaTlsStreamVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsStreamVerifier
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsStreamVerifier
use std::io
use std::security

class JcaTlsStreamVerifier {

    public func getOutputStream(): OutputStream {
    return output
    }

    public func isVerified(): Bool {
    try        {
            return verifier.verify(signature);
        }
    catch (SignatureException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}