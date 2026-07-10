// DefaultMultiBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.DefaultMultiBlockCipher
// 模块: bouncycastle::crypto

class DefaultMultiBlockCipher {

    public func getMultiBlockSize(): Int64 {
    return this.getBlockSize()
    }

    public func processBlocks(in: Array<Int8>, inOff: Int64, blockCount: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let resultLen: Int64 = 0
    let blockSize: Int64 = this.getBlockSize()
    let len: Int64 = blockCount * blockSize
    if (in == out)        {
            in = new byte[len];
            System.arraycopy(out, inOff, in, 0, len) {
        ;
            inOff = 0
    }
    var i = 0
    while (i != blockCount) {
        resultLen += this.processBlock(in, inOff, out, outOff + resultLen)
        inOff += blockSize
        i++
    }
    return resultLen
    }

}