// TeeInputStream.cj — 自动翻译
// 源: org.bouncycastle.util.io.TeeInputStream
// 模块: bouncycastle::util::io

use std::io

class TeeInputStream {

    public func available(): Int64 {
    return input.available()
    }

    public func read(buf: Array<Int8>): Int64 {
    return read(buf, 0, buf.size)
    }

    public func close() {
    this.input.close()
    this.output.close()
    }

    public func getOutputStream(): OutputStream {
    return output
    }

}