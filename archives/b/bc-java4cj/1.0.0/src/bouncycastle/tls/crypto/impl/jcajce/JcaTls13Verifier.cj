// JcaTls13Verifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JcaTls13Verifier
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::jcajce::io::OutputStreamFactory
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::Tls13Verifier
use std::io
use std::security

class JcaTls13Verifier {

    public func getOutputStream(): OutputStream {
    return output
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    try        {
            return verifier.verify(signature);
        }
    catch (SignatureException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}