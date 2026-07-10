// BcTlsStreamSigner.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsStreamSigner
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Signer
use bouncycastle::crypto::io::SignerOutputStream
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsStreamSigner
use std::io

class BcTlsStreamSigner {

    public func getOutputStream(): OutputStream {
    return output
    }

    public func getSignature(): Array<Int8> {
    try        {
            return output.getSigner().generateSignature();
        }
    catch (CryptoException e)        {
            throw new TlsFatalAlert(AlertDescription.internal_error, e);
        }
    }

}