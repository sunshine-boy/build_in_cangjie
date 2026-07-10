// TeeOutputStream.cj — 自动翻译
// 源: org.bouncycastle.util.io.TeeOutputStream
// 模块: bouncycastle::util::io

use std::io

class TeeOutputStream {

    public func write(buf: Array<Int8>) {
    this.output1.write(buf)
    this.output2.write(buf)
    }

    public func flush() {
    this.output1.flush()
    this.output2.flush()
    }

    public func close() {
    this.output1.close()
    this.output2.close()
    }

}