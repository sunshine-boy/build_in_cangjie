// BitBuilder.cj — 自动翻译
// 源: org.bouncycastle.oer.BitBuilder
// 模块: bouncycastle::oer

use bouncycastle::util::Arrays
use std::io
use std::math

class BitBuilder {

    public func writeBit(bit: Int64): BitBuilder {
    if (pos / 8 >= buf.size)        {
            byte[] newBytes = new byte[buf.size + 4];
            Array::copyOf(buf,  pos / 8);
            Arrays.clear(buf) {
        ;
            buf = newBytes
    }
    if (bit == 0) {
        buf[pos / 8] &= ~bits[pos % 8]
    }
    else        {
            buf[pos / 8] |= bits[pos % 8];
        }
    pos++
    return this
    }

    public func writeBits(value: Int64, start: Int64): BitBuilder {
    var p = start - 1
    while (p >= 0) {
        let set: Int64 = (if((value & (1L << p)) > 0) { 1 } else { 0 })
        writeBit(set)
        p--
    }
    return this
    }

    public func write(outputStream: OutputStream): Int64 {
    let l: Int64 = (pos + (pos % 8)) / 8
    outputStream.write(buf, 0, l)
    outputStream.flush()
    return l
    }

    public func writeAndClear(outputStream: OutputStream): Int64 {
    let l: Int64 = (pos + (pos % 8)) / 8
    outputStream.write(buf, 0, l)
    outputStream.flush()
    zero()
    return l
    }

    public func pad() {
    pos = pos + pos % 8
    }

    public func write7BitBytes(value: Int64) {
    // Skip leading zero bytes.
    ro bytes.        boolean writing = false
    var t = 4
    while (t >= 0) {
        if (!writing && (value & 0xFE000000) != 0) {
            writing = true
        }
        if (writing)            {
                writeBit(t).writeBits(value, 32, 7) {
        }
        value <<= 7
        t--
    }
    }

    public func zero() {
    Arrays.clear(buf)
    pos = 0
    }

}