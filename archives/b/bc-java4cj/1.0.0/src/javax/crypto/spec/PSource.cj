// PSource.cj — 自动翻译
// 源: javax.crypto.spec.PSource
// 模块: javax::crypto::spec

class specifies {

    public func getValue(): Array<Int8> {
    return copyOf(p)
    }

    public func copyOf(b: Array<Int8>): Array<Int8> {
    let tmp: Array<Int8> = Array<Int8>(b.size)
    Array::copyOf(b,  b.size)
    return tmp
    }

    public func getAlgorithm(): String {
    return pSrcName
    }

}