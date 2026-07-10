// KeyBox.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.KeyBox
// 模块: bouncycastle::gpg::keybox

use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use std::collection
use std::io

class KeyBox {

    public func getFirstBlob(): FirstBlob {
    return firstBlob
    }

    public func getKeyBlobs(): KeyBlob {
    return keyBlobs
    }

}