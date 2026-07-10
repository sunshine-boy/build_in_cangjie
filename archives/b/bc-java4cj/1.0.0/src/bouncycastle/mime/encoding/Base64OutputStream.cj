// Base64OutputStream.cj — 自动翻译
// 源: org.bouncycastle.mime.encoding.Base64OutputStream
// 模块: bouncycastle::mime::encoding

use bouncycastle::util::encoders::Base64Encoder
use std::io

class Base64OutputStream {

    public func write(b: Int64) {
    inBuf[inPos++] = (byte)b
    if (inPos == INBUF_SIZE)        {
            encodeBlock(inBuf, 0) {
        ;
            inPos = 0
    }
    }

    public func close() {
    if (inPos > 0)        {
            int outPos = ENCODER.encode(inBuf, 0, inPos, outBuf, 0);
            inPos = 0;

            outBuf[outPos++] = (byte)'\r';
            outBuf[outPos++] = (byte)'\n';

            out.write(outBuf, 0, outPos) {
    }
    out.close()
    }

    public func encodeBlock(buf: Array<Int8>, off: Int64) {
    ENCODER.encode(buf, off, INBUF_SIZE, outBuf, 0)
    out.write(outBuf, 0, OUTBUF_SIZE)
    }

}