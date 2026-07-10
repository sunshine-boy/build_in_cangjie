// KeyInformation.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.KeyInformation
// 模块: bouncycastle::gpg::keybox

use bouncycastle::util::Arrays
use std::io

class KeyInformation {

    public func getFingerprint(): Array<Int8> {
    return Arrays.clone(fingerprint)
    }

    public func getKeyFlags(): Int64 {
    return keyFlags
    }

    public func getFiller(): Array<Int8> {
    return Arrays.clone(filler)
    }

    public func getKeyID(): Array<Int8> {
    return Arrays.clone(keyID)
    }

}