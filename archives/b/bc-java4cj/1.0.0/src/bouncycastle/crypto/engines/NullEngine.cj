// NullEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.NullEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException

class NullEngine {

    public func init(forEncryption: Bool, params: CipherParameters) {
    // we don't mind any parameters that may come in
    come in        this.initialised = true
    }

    public func getAlgorithmName(): String {
    return "Null"
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (!initialised)        {
            throw new IllegalStateException("Null engine not initialised") {
    }
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    for (i in 0..blockSize) {
        out[outOff + i] = in[inOff + i]
    }
    return blockSize
    }

    public func reset() {
    // nothing needs to be done
    }

}