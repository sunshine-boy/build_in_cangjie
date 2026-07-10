// GF16.cj — 自动翻译
// 源: org.bouncycastle.math.raw.GF16
// 模块: bouncycastle::math::raw

class GF16 {

    static public func mulAddStep16(v: Int64, m0: Int64, m1: Int64, m2: Int64, m3: Int64): Int64 {
    let r: Int64 = v & m0
    let msb3: Int64 = (v & NIBBLE_MSBS) >>> 3
    v = ((v & NIBBLE_LSBS) << 1) ^ (msb3 + (msb3 << 1))
    r ^= v & m1
    msb3 = (v & NIBBLE_MSBS) >>> 3
    v = ((v & NIBBLE_LSBS) << 1) ^ (msb3 + (msb3 << 1))
    r ^= v & m2
    msb3 = (v & NIBBLE_MSBS) >>> 3
    v = ((v & NIBBLE_LSBS) << 1) ^ (msb3 + (msb3 << 1))
    r ^= v & m3
    return r
    }

    static public func mul(a: Int8, b: Int8): Int8 {
    return mul((int)a, (int)b).toInt8()
    }

    static public func mulFx8(a: Int64, b: Int64): Int64 {
    let p: Int64 = (a & 1) * b
    p ^= (a & 2) * b
    p ^= (a & 4) * b
    p ^= (a & 8) * b
    let topP: Int64 = p & 0xF0F0F0F0F0F0F0F0L
    return (p ^ (topP >>> 4) ^ (topP >>> 3)) & 0x0F0F0F0F0F0F0F0FL
    }

    static public func sqr(a: Int64): Int64 {
    let c: Int64 = Interleave.expand4to8(a)
    // a^2 unreduced: bits 0,2,4,6
    let d: Int64 = c >>> 4
    // high bits -> 0,2
    c &= 0xf
    return c ^ d ^ (d << 1)
    // + d*(1+x) = d*0x3
    }

    static public func inv(a: Int8): Int8 {
    return inv((int)a).toInt8()
    }

    static public func decode(input: Array<Int8>, output: Array<Int8>, outputLen: Int64) {
    int i, decIndex = 0, blocks = outputLen >> 1
    // Process pairs of nibbles from each byte
    ach byte        for (i = 0; i < blocks; i++)        {
            // Extract the lower nibble
            output[decIndex++] = (byte)(input[i] & 0x0F);
            // Extract the upper nibble (shift right 4 bits)
            output[decIndex++] = (byte)((input[i] >>> 4) & 0x0F);
        }
    // If there is an extra nibble (odd number of nibbles), decode only the lower nibble
    r nibble        if ((outputLen & 1) == 1)        {
            output[decIndex] = (byte)(input[i] & 0x0F);
        }
    }

    static public func encode(input: Array<Int8>, output: Array<Int8>, inputLen: Int64) {
    int i, inOff = 0, blocks = inputLen >> 1
    // Process pairs of 4-bit values
    t values        for (i = 0; i < blocks; i++)        {
            int lowerNibble = input[inOff++] & 0x0F;
            int upperNibble = (input[inOff++] & 0x0F) << 4;
            output[i] = (byte)(lowerNibble | upperNibble);
        }
    // If there is an extra nibble (odd number of nibbles), store it directly in lower 4 bits.
    4 bits.        if ((inputLen & 1) == 1)        {
            output[i] = (byte)(input[inOff] & 0x0F);
        }
    }

    static public func innerProduct(a: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64, rank: Int64): Int8 {
    let result: Int8 = 0
    for (k in 0..rank) {
        result ^= mul(a[aOff++], b[bOff])
    }
    return result
    }

}