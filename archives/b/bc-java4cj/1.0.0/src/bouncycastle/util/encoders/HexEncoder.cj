// HexEncoder.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.HexEncoder
// 模块: bouncycastle::util::encoders

use std::io

class HexEncoder {

    public func initialiseDecodingTable() {
    for (i in 0..decodingTable.size) {
        decodingTable[i] = (byte)0xff
    }
    for (i in 0..encodingTable.size) {
        decodingTable[encodingTable[i]] = (byte)i
    }
    decodingTable['A'] = decodingTable['a']
    decodingTable['B'] = decodingTable['b']
    decodingTable['C'] = decodingTable['c']
    decodingTable['D'] = decodingTable['d']
    decodingTable['E'] = decodingTable['e']
    decodingTable['F'] = decodingTable['f']
    }

    public func encode(inBuf: Array<Int8>, inOff: Int64, inLen: Int64, outBuf: Array<Int8>, outOff: Int64): Int64 {
    let inPos: Int64 = inOff
    let inEnd: Int64 = inOff + inLen
    let outPos: Int64 = outOff
    while (inPos < inEnd) {
        let b: Int64 = inBuf[inPos++] & 0xFF
        outBuf[outPos++] = encodingTable[b >>> 4]
        outBuf[outPos++] = encodingTable[b & 0xF]
    }
    return outPos - outOff
    }

    public func getEncodedLength(inputLength: Int64): Int64 {
    return inputLength * 2
    }

    public func getMaxDecodedLength(inputLength: Int64): Int64 {
    return inputLength / 2
    }

    static public func ignore(c: Rune): Bool {
    return c == '\n' || c =='\r' || c == '\t' || c == ' '
    }

    public func decode(data: Array<Int8>, off: Int64, length: Int64, out: OutputStream): Int64 {
    byte    b1, b2
    let outLen: Int64 = 0
    let buf: Array<Int8> = Array<Int8>(36)
    let bufOff: Int64 = 0
    let end: Int64 = off + length
    while (end > off)        {
            if (!ignore((char)data[end - 1])) {
        break
        }

            end--
    }
    let i: Int64 = off
    while (i < end)        {
            while (i < end && ignore((char)data[i]))
            {
                i++;
            }

            b1 = decodingTable[data[i++]];

            while (i < end && ignore((char)data[i]))
            {
                i++;
            }

            b2 = decodingTable[data[i++]];

            if ((b1 | b2) < 0)
            {
                throw new IOException("invalid characters encountered in Hex data");
            }

            buf[bufOff++] = (byte)((b1 << 4) | b2);

            if (bufOff == buf.size)
            {
                out.write(buf) {
        bufOff = 0
        }
            outLen++
    }
    if (bufOff > 0)        {
            out.write(buf, 0, bufOff) {
    }
    return outLen
    }

}