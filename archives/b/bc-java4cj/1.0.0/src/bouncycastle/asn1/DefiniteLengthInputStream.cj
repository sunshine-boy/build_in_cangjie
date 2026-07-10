// DefiniteLengthInputStream.cj — 自动翻译
// 源: org.bouncycastle.asn1.DefiniteLengthInputStream
// 模块: bouncycastle::asn1

use bouncycastle::util::io::Streams
use std::io

class DefiniteLengthInputStream {

    public func read(): Int64 {
    if (_remaining == 0) {
        return -1
    }
    let b: Int64 = _in.read()
    if (b < 0)        {
            throw new EOFException("DEF length " + _originalLength + " object truncated by " + _remaining) {
    }
    if (--_remaining == 0)        {
            setParentEofDetect(true) {
    }
    return b
    }

}