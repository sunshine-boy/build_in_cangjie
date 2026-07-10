// SignerOutputStream.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.SignerOutputStream
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::crypto::Signer
use std::io

class SignerOutputStream {

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    sig.update(bytes, off, len)
    }

}