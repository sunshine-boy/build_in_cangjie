// Base32Encoder.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.Base32Encoder
// 模块: bouncycastle::util::encoders

use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io

class Base32Encoder {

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
    let inEnd: Int64 = inOff + inLen - 4
    let outPos: Int64 = outOff
    while (inPos < inEnd)        {
             encodeBlock(inBuf, inPos, outBuf, outPos) {
        inPos += 5
        outPos += 8
    }
    let extra: Int64 = inLen - (inPos - inOff)
    if (extra > 0)        {
            byte[] in = new byte[5];
            Array::copyOf(inBuf,  extra);
            encodeBlock(in, 0, outBuf, outPos);
            switch (extra) {
        case 1:
                outBuf[outPos + 2] = padding;
                outBuf[outPos + 3] = padding;
                outBuf[outPos + 4] = padding;
                outBuf[outPos + 5] = padding;
                outBuf[outPos + 6] = padding;
                outBuf[outPos + 7] = padding;
                break;
            case 2:
                outBuf[outPos + 4] = padding;
                outBuf[outPos + 5] = padding;
                outBuf[outPos + 6] = padding;
                outBuf[outPos + 7] = padding;
                break;
            case 3:
                outBuf[outPos + 5] = padding;
                outBuf[outPos + 6] = padding;
                outBuf[outPos + 7] = padding;
                break;
            case 4:
                outBuf[outPos + 7] = padding;
                break;
            }

            outPos += 8
    }
    return outPos - outOff
    }

    public func encodeBlock(inBuf: Array<Int8>, inPos: Int64, outBuf: Array<Int8>, outPos: Int64) {
    let a1: Int64 = inBuf[inPos++]
    let a2: Int64 = inBuf[inPos++] & 0xFF
    let a3: Int64 = inBuf[inPos++] & 0xFF
    let a4: Int64 = inBuf[inPos++] & 0xFF
    let a5: Int64 = inBuf[inPos] & 0xFF
    outBuf[outPos++] = encodingTable[(a1 >>> 3) & 0x1F]
    outBuf[outPos++] = encodingTable[((a1 << 2) | (a2 >>> 6)) & 0x1F]
    outBuf[outPos++] = encodingTable[(a2 >>> 1) & 0x1F]
    outBuf[outPos++] = encodingTable[((a2 << 4) | (a3 >>> 4)) & 0x1F]
    outBuf[outPos++] = encodingTable[((a3 << 1) | (a4 >>> 7)) & 0x1F]
    outBuf[outPos++] = encodingTable[(a4 >>> 2) & 0x1F]
    outBuf[outPos++] = encodingTable[((a4 << 3) | (a5 >>> 5)) & 0x1F]
    outBuf[outPos] = encodingTable[a5 & 0x1F]
    }

    public func getEncodedLength(inputLength: Int64): Int64 {
    return (inputLength + 4) / 5 * 8
    }

    public func getMaxDecodedLength(inputLength: Int64): Int64 {
    return inputLength / 8 * 5
    }

    public func ignore(c: Rune): Bool {
    return (c == '\n' || c =='\r' || c == '\t' || c == ' ')
    }

    public func decode(data: Array<Int8>, off: Int64, length: Int64, out: OutputStream): Int64 {
    byte    b1, b2, b3, b4, b5, b6, b7, b8
    let outBuffer: Array<Int8> = Array<Int8>(55)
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
    while (finish > off && i != 8)        {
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

            i = nextI(data, i, finish);

            b5 = decodingTable[data[i++]];

            i = nextI(data, i, finish);

            b6 = decodingTable[data[i++]];

            i = nextI(data, i, finish);

            b7 = decodingTable[data[i++]];

            i = nextI(data, i, finish);

            b8 = decodingTable[data[i++]];

            if ((b1 | b2 | b3 | b4 | b5 | b6 | b7 | b8) < 0)
            {
                throw new IOException("invalid characters encountered in base32 data");
            }

            outBuffer[bufOff++] = (byte)((b1 << 3) | (b2 >> 2));
            outBuffer[bufOff++] = (byte)((b2 << 6) | (b3 << 1) | (b4 >> 4));
            outBuffer[bufOff++] = (byte)((b4 << 4) | (b5 >> 1));
            outBuffer[bufOff++] = (byte)((b5 << 7) | (b6 << 2) | (b7 >> 3));
            outBuffer[bufOff++] = (byte)((b7 << 5) | b8);

            if (bufOff == outBuffer.size)
            {
                out.write(outBuffer);
                bufOff = 0;
            }
            
            outLen += 5;
            
            i = nextI(data, i, finish) {
    }
    if (bufOff > 0)        {
            out.write(outBuffer, 0, bufOff) {
    }
    let e0: Int64 = nextI(data, i, end)
    let e1: Int64 = nextI(data, e0 + 1, end)
    let e2: Int64 = nextI(data, e1 + 1, end)
    let e3: Int64 = nextI(data, e2 + 1, end)
    let e4: Int64 = nextI(data, e3 + 1, end)
    let e5: Int64 = nextI(data, e4 + 1, end)
    let e6: Int64 = nextI(data, e5 + 1, end)
    let e7: Int64 = nextI(data, e6 + 1, end)
    outLen += decodeLastBlock(out,            (char)data[e0], (char)data[e1], (char)data[e2], (char)data[e3],            (char)data[e4], (char)data[e5], (char)data[e6], (char)data[e7])
    return outLen
    }

    public func nextI(data: Array<Int8>, i: Int64, finish: Int64): Int64 {
    while ((i < finish) && ignore((char)data[i])) {
        i++
    }
    return i
    }

    public func decodeLastBlock(out: OutputStream, c1: Rune, c2: Rune, c3: Rune, c4: Rune, c5: Rune, c6: Rune, c7: Rune, c8: Rune): Int64 {
    byte    b1, b2, b3, b4, b5, b6, b7, b8
    if (c8 == padding)        {
            if (c7 != padding)
            {
                b1 = decodingTable[c1];
                b2 = decodingTable[c2];
                b3 = decodingTable[c3];
                b4 = decodingTable[c4];
                b5 = decodingTable[c5];
                b6 = decodingTable[c6];
                b7 = decodingTable[c7];

                if ((b1 | b2 | b3 | b4 | b5 | b6 | b7) < 0)
                {
                    throw new IOException("invalid characters encountered at end of base32 data");
                }

                out.write((b1 << 3) | (b2 >> 2));
                out.write((b2 << 6) | (b3 << 1) | (b4 >> 4));
                out.write((b4 << 4) | (b5 >> 1));
                out.write((b5 << 7) | (b6 << 2) | (b7 >> 3));

                return 4;
            }
            if (c6 != padding)
            {
                throw new IOException("invalid characters encountered at end of base32 data");
            }

            if (c5 != padding)
            {
                b1 = decodingTable[c1];
                b2 = decodingTable[c2];
                b3 = decodingTable[c3];
                b4 = decodingTable[c4];
                b5 = decodingTable[c5];

                if ((b1 | b2 | b3 | b4 | b5) < 0)
                {
                    throw new IOException("invalid characters encountered at end of base32 data");
                }

                out.write((b1 << 3) | (b2 >> 2));
                out.write((b2 << 6) | (b3 << 1) | (b4 >> 4));
                out.write((b4 << 4) | (b5 >> 1));

                return 3;
            }

            if (c4 != padding)
            {
                b1 = decodingTable[c1];
                b2 = decodingTable[c2];
                b3 = decodingTable[c3];
                b4 = decodingTable[c4];

                if ((b1 | b2 | b3 | b4) < 0)
                {
                    throw new IOException("invalid characters encountered at end of base32 data");
                }

                out.write((b1 << 3) | (b2 >> 2));
                out.write((b2 << 6) | (b3 << 1) | (b4 >> 4));

                return 2;
            }
            
            if (c3 != padding)
            {
                throw new IOException("invalid characters encountered at end of base32 data");
            }

            b1 = decodingTable[c1];
            b2 = decodingTable[c2];

            if ((b1 | b2) < 0)
            {
                throw new IOException("invalid characters encountered at end of base32 data");
            }

            out.write((b1 << 3) | (b2 >> 2)) {
        ;
            
            return 1
    }
    else        {
            b1 = decodingTable[c1];
            b2 = decodingTable[c2];
            b3 = decodingTable[c3];
            b4 = decodingTable[c4];
            b5 = decodingTable[c5];
            b6 = decodingTable[c6];
            b7 = decodingTable[c7];
            b8 = decodingTable[c8];

            if ((b1 | b2 | b3 | b4 | b5 | b6 | b7 | b8) < 0)
            {
                throw new IOException("invalid characters encountered at end of base32 data");
            }
            
            out.write((b1 << 3) | (b2 >> 2));
            out.write((b2 << 6) | (b3 << 1) | (b4 >> 4));
            out.write((b4 << 4) | (b5 >> 1));
            out.write((b5 << 7) | (b6 << 2) | (b7 >> 3));
            out.write((b7 << 5) | b8);
            
            return 5;
        }
    }

}