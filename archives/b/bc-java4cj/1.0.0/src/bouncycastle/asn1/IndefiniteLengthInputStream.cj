// IndefiniteLengthInputStream.cj — 自动翻译
// 源: org.bouncycastle.asn1.IndefiniteLengthInputStream
// 模块: bouncycastle::asn1

use std::io

class IndefiniteLengthInputStream {

    public func checkForEof(): Bool {
    if (!_eofReached && _eofOn00 && (_b1 == 0x00 && _b2 == 0x00))        {
            _eofReached = true;
            setParentEofDetect(true) {
    }
    return _eofReached
    }

    public func read(b: Array<Int8>, off: Int64, len: Int64): Int64 {
    // Only use this optimisation if we aren't checking for 00
    g for 00        if (_eofOn00 || len < 3)        {
            return super.read(b, off, len);
        }
    if (_eofReached) {
        return -1
    }
    let numRead: Int64 = _in.read(b, off + 2, len - 2)
    if (numRead < 0)        {
            // Corrupted stream
            throw new EOFException() {
    }
    b[off] = (byte)_b1
    b[off + 1] = (byte)_b2
    _b1 = _in.read()
    _b2 = _in.read()
    if (_b2 < 0)        {
            // Corrupted stream
            throw new EOFException() {
    }
    return numRead + 2
    }

}