// Base64Encoder.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.Base64Encoder
// 模块: bouncycastle::util::encoders

use std::io

class Base64Encoder {

    public func initialiseDecodingTable() {
    for (i in 0..decodingTable.size) {
        decodingTable[i] = (byte)0xff
    }
    for (i in 0..encodingTable.size) {
        decodingTable[encodingTable[i]] = (byte)i
    }
    }

    public func encode(inBuf: Array<Int8>, inOff: Int64, inLen: Int64, outBuf: Array<Int8>, outOff: Int64): Int64 {
    let inPos: Int64 = inOff
    let inEnd: Int64 = inOff + inLen - 2
    let outPos: Int64 = outOff
    while (inPos < inEnd)        {
            int a1 = inBuf[inPos++];
            int a2 = inBuf[inPos++] & 0xFF;
            int a3 = inBuf[inPos++] & 0xFF;

            outBuf[outPos++] = encodingTable[(a1 >>> 2) & 0x3F];
            outBuf[outPos++] = encodingTable[((a1 << 4) | (a2 >>> 4)) & 0x3F];
            outBuf[outPos++] = encodingTable[((a2 << 2) | (a3 >>> 6)) {
        & 0x3F]
        outBuf[outPos++] = encodingTable[a3 & 0x3F]
    }
    match (inLen - (inPos - inOff))        {
        case 1:
        {
            int a1 = inBuf[inPos++] & 0xFF;

            outBuf[outPos++] = encodingTable[(a1 >>> 2) & 0x3F];
            outBuf[outPos++] = encodingTable[(a1 << 4) & 0x3F];
            outBuf[outPos++] = padding;
            outBuf[outPos++] = padding;
            break;
        }
        case 2:
        {
            int a1 = inBuf[inPos++] & 0xFF;
            int a2 = inBuf[inPos++] & 0xFF;

            outBuf[outPos++] = encodingTable[(a1 >>> 2) & 0x3F];
            outBuf[outPos++] = encodingTable[((a1 << 4) | (a2 >>> 4)) & 0x3F];
            outBuf[outPos++] = encodingTable[(a2 << 2) {
    }
    return outPos - outOff
    }

    public func getEncodedLength(inputLength: Int64): Int64 {
    return (inputLength + 2) / 3 * 4
    }

    public func getMaxDecodedLength(inputLength: Int64): Int64 {
    return inputLength / 4 * 3
    }

    public func ignore(c: Rune): Bool {
    return (c == '\n' || c =='\r' || c == '\t' || c == ' ')
    }

    public func decode(data: Array<Int8>, off: Int64, length: Int64, out: OutputStream): Int64 {
    byte    b1, b2, b3, b4
    let outBuffer: Array<Int8> = Array<Int8>(54)
    // S/MIME standard
    let bufOff: Int64 = 0
    let outLen: Int64 = 0
    let end: Int64 = off + length
    while (end > off)        {
            if (!ignore((char)data[end - 1])) {
        break
        }
            
            end--
    }
    // empty data!
    pty data!        if (end == 0)        {
            return 0;
        }
    let i: Int64 = 0
    let finish: Int64 = end
    while (finish > off && i != 4)        {
            if (!ignore((char)data[finish - 1])) {
        i++
        }

            finish--
    }
    i = nextI(data, off, finish)
    while (i < finish)        {
            b1 = decodingTable[data[i++]];
            
            i = nextI(data, i, finish);
            
            b2 = decodingTable[data[i++]];
            
            i = nextI(data, i, finish);
            
            b3 = decodingTable[data[i++]];
            
            i = nextI(data, i, finish);
            
            b4 = decodingTable[data[i++]];

            if ((b1 | b2 | b3 | b4) < 0)
            {
                throw new IOException("invalid characters encountered in base64 data");
            }

            outBuffer[bufOff++] = (byte)((b1 << 2) | (b2 >> 4));
            outBuffer[bufOff++] = (byte)((b2 << 4) | (b3 >> 2));
            outBuffer[bufOff++] = (byte)((b3 << 6) | b4);
            
            if (bufOff == outBuffer.size)
            {
                out.write(outBuffer);
                bufOff = 0;
            }
            
            outLen += 3;
            
            i = nextI(data, i, finish) {
    }
    if (bufOff > 0)        {
            out.write(outBuffer, 0, bufOff) {
    }
    let e0: Int64 = nextI(data, i, end)
    let e1: Int64 = nextI(data, e0 + 1, end)
    let e2: Int64 = nextI(data, e1 + 1, end)
    let e3: Int64 = nextI(data, e2 + 1, end)
    outLen += decodeLastBlock(out, (char)data[e0], (char)data[e1], (char)data[e2], (char)data[e3])
    return outLen
    }

    public func nextI(data: Array<Int8>, i: Int64, finish: Int64): Int64 {
    while ((i < finish) && ignore((char)data[i])) {
        i++
    }
    return i
    }

    public func decodeLastBlock(out: OutputStream, c1: Rune, c2: Rune, c3: Rune, c4: Rune): Int64 {
    byte    b1, b2, b3, b4
    if (c3 == padding)        {
            if (c4 != padding)
            {
                throw new IOException("invalid characters encountered at end of base64 data");
            }
            
            b1 = decodingTable[c1];
            b2 = decodingTable[c2];

            if ((b1 | b2) < 0)
            {
                throw new IOException("invalid characters encountered at end of base64 data");
            }

            out.write((b1 << 2) | (b2 >> 4)) {
        ;
            
            return 1
    }
    else if (c4 == padding)        {
            b1 = decodingTable[c1];
            b2 = decodingTable[c2];
            b3 = decodingTable[c3];

            if ((b1 | b2 | b3) < 0)
            {
                throw new IOException("invalid characters encountered at end of base64 data");
            }
            
            out.write((b1 << 2) | (b2 >> 4));
            out.write((b2 << 4) | (b3 >> 2));
            
            return 2;
        }
    else        {
            b1 = decodingTable[c1];
            b2 = decodingTable[c2];
            b3 = decodingTable[c3];
            b4 = decodingTable[c4];

            if ((b1 | b2 | b3 | b4) < 0)
            {
                throw new IOException("invalid characters encountered at end of base64 data");
            }
            
            out.write((b1 << 2) | (b2 >> 4));
            out.write((b2 << 4) | (b3 >> 2));
            out.write((b3 << 6) | b4);
            
            return 3;
        }
    }

}