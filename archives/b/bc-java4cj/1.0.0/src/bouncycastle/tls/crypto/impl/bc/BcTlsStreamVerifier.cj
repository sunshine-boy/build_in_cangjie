// BcTlsStreamVerifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsStreamVerifier
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::Signer
use bouncycastle::crypto::io::SignerOutputStream
use bouncycastle::tls::crypto::TlsStreamVerifier
use std::io

class BcTlsStreamVerifier {

    public func getOutputStream(): OutputStream {
    return output
    }

    public func isVerified(): Bool {
    return output.getSigner().verifySignature(signature)
    }

}