// HexTranslator.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.HexTranslator
// 模块: bouncycastle::util::encoders

class assumes {

    public func getEncodedBlockSize(): Int64 {
    return 2
    }

    public func encode(in: Array<Int8>, inOff: Int64, length: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    for (i in 0..length) {
        out[outOff + j] = hexTable[(in[inOff] >> 4) & 0x0f]
        out[outOff + j + 1] = hexTable[in[inOff] & 0x0f]
        inOff++
    }
    return length * 2
    }

    public func getDecodedBlockSize(): Int64 {
    return 1
    }

    public func decode(in: Array<Int8>, inOff: Int64, length: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let halfLength: Int64 = length / 2
    byte left, right
    for (i in 0..halfLength) {
        left  = in[inOff + i * 2]
        right = in[inOff + i * 2 + 1]
        if (left < (byte)'a')            {
                out[outOff] = (byte)((left - '0') << 4) {
        }
        else            {
                out[outOff] = (byte)((left - 'a' + 10) << 4);
            }
        if (right < (byte)'a')            {
                out[outOff] += (byte)(right - '0') {
        }
        else            {
                out[outOff] += (byte)(right - 'a' + 10);
            }
        outOff++
    }
    return halfLength
    }

}