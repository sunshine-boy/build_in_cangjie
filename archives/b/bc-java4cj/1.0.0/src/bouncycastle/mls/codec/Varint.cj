// Varint.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Varint
// 模块: bouncycastle::mls::codec

use std::io

class Varint {

    public func writeTo(stream: MLSOutputStream) {
    if (value <= MAX_1)        {
            stream.write((byte)(HEADER_1 | value)) {
    }
    else if (value <= MAX_2)        {
            stream.write((short)(HEADER_2 | value));
        }
    else if (value <= Varint.MAX_4)        {
            stream.write(HEADER_4 | value);
        }
    else        {
            throw new IOException("Varint is too big to encode");
        }
    }

}