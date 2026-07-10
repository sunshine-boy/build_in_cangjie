// Base64InputStream.cj — 自动翻译
// 源: org.bouncycastle.mime.encoding.Base64InputStream
// 模块: bouncycastle::mime::encoding

use std::io

class Base64InputStream {

    public func decode(in0: Int64, in1: Int64, in2: Int64, in3: Int64, out: Array<Int64>): Int64 {
    int    b1, b2, b3, b4
    if (in3 < 0)        {
            throw new EOFException("unexpected end of file in armored stream.") {
    }
    if (in2 == '=')        {
            b1 = decodingTable[in0] &0xff;
            b2 = decodingTable[in1] & 0xff;

            out[2] = ((b1 << 2) | (b2 >> 4)) {
        & 0xff;

            return 2
    }
    else if (in3 == '=')        {
            b1 = decodingTable[in0];
            b2 = decodingTable[in1];
            b3 = decodingTable[in2];

            out[1] = ((b1 << 2) | (b2 >> 4)) & 0xff;
            out[2] = ((b2 << 4) | (b3 >> 2)) & 0xff;

            return 1;
        }
    else        {
            b1 = decodingTable[in0];
            b2 = decodingTable[in1];
            b3 = decodingTable[in2];
            b4 = decodingTable[in3];

            out[0] = ((b1 << 2) | (b2 >> 4)) & 0xff;
            out[1] = ((b2 << 4) | (b3 >> 2)) & 0xff;
            out[2] = ((b3 << 6) | b4) & 0xff;

            return 0;
        }
    }

    public func available(): Int64 {
    // We can't guarantee 'in.available()' bytes aren't all spaces
    l spaces        return 0
    }

    public func read(): Int64 {
    if (bufPtr > 2)        {
            int in0 = readIgnoreSpaceFirst();
            if (in0 < 0)
            {
//                isEndOfStream = true;
                return -1;
            }

            int in1 = readIgnoreSpace();
            int in2 = readIgnoreSpace();
            int in3 = readIgnoreSpace();

            bufPtr = decode(in0, in1, in2, in3, outBuf) {
    }
    return outBuf[bufPtr++]
    }

    public func close() {
    in.close()
    }

    public func readIgnoreSpace(): Int64 {
    while ()        {
            int c) {
        )            {
            case ' ':
            case '\t':
                break;
            default:
                return c;
            }
        switch (c = in.read(
    }
    }

    public func readIgnoreSpaceFirst(): Int64 {
    while ()        {
            int c) {
        )            {
            case ' ':
            case '\n':
            case '\r':
            case '\t':
                break;
            default:
                return c;
            }
        switch (c = in.read(
    }
    }

}