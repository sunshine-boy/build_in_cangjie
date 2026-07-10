// WrappedGeneratorStream.cj — 自动翻译
// 源: org.bouncycastle.openpgp.WrappedGeneratorStream
// 模块: bouncycastle::openpgp

use std::io

class WrappedGeneratorStream {

    public func write(bytes: Array<Int8>) {
    _out.write(bytes)
    }

    public func flush() {
    _out.flush()
    }

    public func close() {
    _sGen.close()
    }

}