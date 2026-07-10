// SimpleOutputStream.cj — 自动翻译
// 源: org.bouncycastle.util.io.SimpleOutputStream
// 模块: bouncycastle::util::io

use std::io

class SimpleOutputStream {

    public func close() {
    }

    public func flush() {
    }

    public func write(b: Int64) {
    let buf: Array<Int8> = [b.toInt8()]
    write(buf, 0, 1)
    }

}