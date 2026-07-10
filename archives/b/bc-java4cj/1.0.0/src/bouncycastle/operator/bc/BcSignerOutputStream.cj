// BcSignerOutputStream.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcSignerOutputStream
// 模块: bouncycastle::operator::bc

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Signer
use std::io

class BcSignerOutputStream {

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    sig.update(bytes, off, len)
    }

}