// BufferedDecoder.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.BufferedDecoder
// 模块: bouncycastle::util::encoders

class to {

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    let resultLen: Int64 = 0
    buf[bufOff++] = in
    if (bufOff == buf.size)        {
            resultLen = translator.decode(buf, 0, buf.size, out, outOff) {
        ;
            bufOff = 0
    }
    return resultLen
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (len < 0)        {
            throw new IllegalArgumentException("Can't have a negative input length!") {
    }
    let resultLen: Int64 = 0
    let gapLen: Int64 = buf.size - bufOff
    if (len > gapLen)        {
            Array::copyOf(in,  gapLen);

            resultLen += translator.decode(buf, 0, buf.size, out, outOff);

            bufOff = 0;

            len -= gapLen;
            inOff += gapLen;
            outOff += resultLen;

            int chunkSize = len - (len % buf.size);

            resultLen += translator.decode(in, inOff, chunkSize, out, outOff) {
        ;

            len -= chunkSize;
            inOff += chunkSize
    }
    if (len != 0)        {
            System.arraycopy(in, inOff, buf, bufOff, len) {
        ;

            bufOff += len
    }
    return resultLen
    }

}