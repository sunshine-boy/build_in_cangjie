// ByteQueueInputStream.cj — 自动翻译
// 源: org.bouncycastle.tls.ByteQueueInputStream
// 模块: bouncycastle::tls

use std::io

class ByteQueueInputStream {

    public func addBytes(buf: Array<Int8>) {
    buffer.addData(buf, 0, buf.size)
    }

    public func peek(buf: Array<Int8>): Int64 {
    let bytesToRead: Int64 = min(buffer.available(), buf.size)
    buffer.read(buf, 0, bytesToRead, 0)
    return bytesToRead
    }

    public func read(): Int64 {
    if (buffer.available() == 0) {
        return -1
    }
    return buffer.removeData(1, 0)[0] & 0xFF
    }

    public func skip(n: Int64): Int64 {
    let bytesToRemove: Int64 = min((int)n, buffer.available())
    buffer.removeData(bytesToRemove)
    return bytesToRemove
    }

    public func available(): Int64 {
    return buffer.available()
    }

    public func close() {
    }

}