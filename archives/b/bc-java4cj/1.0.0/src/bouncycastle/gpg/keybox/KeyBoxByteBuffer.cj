// KeyBoxByteBuffer.cj — 自动翻译
// 源: org.bouncycastle.gpg.keybox.KeyBoxByteBuffer
// 模块: bouncycastle::gpg::keybox

use std::io

class KeyBoxByteBuffer {

    public func size(): Int64 {
    return this.buffer.limit() - 20
    }

    public func rangeOf(start: Int64, end: Int64): Array<Int8> {
    if (end - start < 0 || start < 0)        {
            throw new IllegalArgumentException("invalid range " + start + ":" + end) {
    }
    if (end > buffer.limit())        {
            throw new IllegalArgumentException("range exceeds buffer remaining") {
    }
    let p: Int64 = buffer.position()
    ((java.nio.Buffer)buffer).position(start)
    let data: Array<Int8> = Array<Int8>(end - start)
    buffer[data]
    ((java.nio.Buffer)buffer).position(p)
    return data
    }

    public func hasRemaining(): Bool {
    return buffer.hasRemaining()
    }

    public func remaining(): Int64 {
    return buffer.remaining()
    }

    public func position(): Int64 {
    return buffer.position()
    }

    public func u16(): Int64 {
    return (u8() << 8) | u8()
    }

    public func u32(): Int64 {
    // mask to the unsigned 32-bit range: the value is assembled in int arithmetic, so without
    // the mask a field with bit 31 set would be sign-extended to a negative long on widening.
    withoutidening.        return ((u8() << 24) | (u8() << 16) | (u8() << 8) | u8()) & 0xFFFFFFFFL
    }

    public func u8(): Int64 {
    return ((int)buffer.get() & 0xFF)
    }

    public func consume(size: Int64) {
    if (size > remaining())        {
            throw new IllegalArgumentException("size exceeds buffer remaining");
        }        while (--size >= 0)        {
            buffer.get() {
    }
    }

    public func bN(size: Int64): Array<Int8> {
    if (size < 0)        {
            throw new IllegalArgumentException("size less than 0") {
    }
    if (size > remaining())        {
            throw new IllegalArgumentException("size exceeds buffer remaining") {
    }
    let b: Array<Int8> = Array<Int8>(size)
    buffer[b]
    return b
    }

    public func getBuffer(): ByteBuffer {
    return buffer
    }

}