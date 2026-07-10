// BcTls13Verifier.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTls13Verifier
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::Signer
use bouncycastle::crypto::io::SignerOutputStream
use bouncycastle::tls::crypto::Tls13Verifier
use std::io

class BcTls13Verifier {

    public func getOutputStream(): OutputStream {
    return output
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    return output.getSigner().verifySignature(signature)
    }

}