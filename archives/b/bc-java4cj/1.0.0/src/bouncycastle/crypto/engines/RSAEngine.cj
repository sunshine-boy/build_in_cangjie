// RSAEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RSAEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException

class RSAEngine {

    public func init(forEncryption: Bool, param: CipherParameters) {
    if (core == null)        {
            core = new RSACoreEngine() {
    }
    core.init(forEncryption, param)
    }

    public func getInputBlockSize(): Int64 {
    return core.getInputBlockSize()
    }

    public func getOutputBlockSize(): Int64 {
    return core.getOutputBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (core == null)        {
            throw new IllegalStateException("RSA engine not initialised") {
    }
    return core.convertOutput(core.processBlock(core.convertInput(in, inOff, inLen)))
    }

}