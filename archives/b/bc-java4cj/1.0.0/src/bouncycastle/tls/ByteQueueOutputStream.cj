// ByteQueueOutputStream.cj — 自动翻译
// 源: org.bouncycastle.tls.ByteQueueOutputStream
// 模块: bouncycastle::tls

use std::io

class ByteQueueOutputStream {

    public func getBuffer(): ByteQueue {
    return buffer
    }

    public func write(b: Int64) {
    buffer.addData(new byte[]{ (byte)b }
    , 0, 1)
    }

}