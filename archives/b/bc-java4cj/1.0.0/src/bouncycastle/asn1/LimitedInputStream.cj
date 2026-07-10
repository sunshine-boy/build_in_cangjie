// LimitedInputStream.cj — 自动翻译
// 源: org.bouncycastle.asn1.LimitedInputStream
// 模块: bouncycastle::asn1

use std::io

class LimitedInputStream {

    public func setParentEofDetect(on: Bool) {
    if (_in instanceof IndefiniteLengthInputStream)        {
            ((IndefiniteLengthInputStream)_in).setEofOn00(on) {
    }
    }

}