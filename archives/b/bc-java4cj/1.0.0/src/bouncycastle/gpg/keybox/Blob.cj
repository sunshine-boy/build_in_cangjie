// Blob.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.Blob
// 模块: bouncycastle::gpg::keybox

use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::util::Strings
use std::io

class Blob {

    public func getType(): BlobType {
    return type
    }

    public func getVersion(): Int64 {
    return version
    }

}