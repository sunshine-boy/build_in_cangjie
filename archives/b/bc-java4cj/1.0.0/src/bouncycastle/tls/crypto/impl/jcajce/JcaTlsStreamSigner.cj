// JcaTlsStreamSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsStreamSigner
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io
use std::security

class JcaTlsStreamSigner {

    public func getOutputStream(): OutputStream {
    return output
    }

    public func getSignature(): Array<Int8> {
    try        {
            return signer.sign();
        }
    catch (SignatureException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}