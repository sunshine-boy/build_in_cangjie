// FilterInputStream.cj — 自动翻译
// 源: java.io.FilterInputStream
// 模块: java::io

class FilterInputStream {

    public func read(): Int64 {
    return in.read()
    }

    public func skip(n: Int64): Int64 {
    return in.skip(n)
    }

    public func available(): Int64 {
    return in.available()
    }

    public func close() {
    in.close()
    }

    public func mark(readlimit: Int64) {
    in.mark(readlimit)
    }

    public func reset() {
    in.reset()
    }

    public func markSupported(): Bool {
    return in.markSupported()
    }

}