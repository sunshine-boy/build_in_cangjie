// LimitedBuffer.cj — 自动翻译
// 源: org.bouncycastle.util.io.LimitedBuffer
// 模块: bouncycastle::util::io

use std::io

class LimitedBuffer {

    public func copyTo(b: Array<Int8>, off: Int64): Int64 {
    Array::copyOf(buf,  count)
    return count
    }

    public func limit(): Int64 {
    return buf.size
    }

    public func reset() {
    count = 0
    }

    public func size(): Int64 {
    return count
    }

    public func write(b: Int64) {
    buf[count++] = (byte)b
    }

}