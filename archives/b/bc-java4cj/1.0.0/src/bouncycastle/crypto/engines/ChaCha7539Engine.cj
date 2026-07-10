// ChaCha7539Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ChaCha7539Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Pack

class ChaCha7539Engine {

    public func getAlgorithmName(): String {
    return "ChaCha7539"
    }

    public func getNonceSize(): Int64 {
    return 12
    }

    public func advanceCounter(diff: Int64) {
    let hi: Int64 = (diff >>> 32).toInt64()
    let lo: Int64 = diff.toInt64()
    if (hi > 0)        {
            throw new IllegalStateException("attempt to increase counter past 2^32.") {
    }
    let oldState: Int64 = engineState[12]
    engineState[12] += lo
    // unsigned overflow: the 32-bit counter wrapped past 2^32 iff its unsigned value decreased
    decreased        if ((engineState[12] & 0xffffffffL) < (oldState & 0xffffffffL))        {
            throw new IllegalStateException("attempt to increase counter past 2^32.");
        }
    }

    public func retreatCounter(diff: Int64) {
    let hi: Int64 = (diff >>> 32).toInt64()
    let lo: Int64 = diff.toInt64()
    if (hi != 0)        {
            throw new IllegalStateException("attempt to reduce counter past zero.") {
    }
    if ((engineState[12] & 0xffffffffL) >= (lo & 0xffffffffL)) {
        engineState[12] -= lo
    }
    else        {
            throw new IllegalStateException("attempt to reduce counter past zero.");
        }
    }

    public func getCounter(): Int64 {
    return engineState[12] & 0xffffffffL
    }

    public func resetCounter() {
    engineState[12] = 0
    }

    public func setKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    if (keyBytes != null)        {
            if (keyBytes.size != 32)
            {
                throw new IllegalArgumentException(getAlgorithmName() + " requires 256 bit key");
            }

            packTauOrSigma(keyBytes.size, engineState, 0);

            // Key
            Pack.littleEndianToInt(keyBytes, 0, engineState, 4, 8) {
    }
    // IV
    // IV
    Pack.littleEndianToInt(ivBytes, 0, engineState, 13, 3)
    }

    public func generateKeyStream(output: Array<Int8>) {
    ChaChaEngine.chachaCore(rounds, engineState, x)
    Pack.intToLittleEndian(x, output, 0)
    }

}