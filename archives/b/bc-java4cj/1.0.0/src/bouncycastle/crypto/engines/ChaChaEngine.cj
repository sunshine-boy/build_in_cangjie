// ChaChaEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ChaChaEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Integers
use bouncycastle::util::Pack

class ChaChaEngine {

    public func getAlgorithmName(): String {
    return "ChaCha" + rounds
    }

    public func advanceCounter(diff: Int64) {
    let hi: Int64 = (diff >>> 32).toInt64()
    let lo: Int64 = diff.toInt64()
    if (hi > 0) {
        engineState[13] += hi
    }
    let oldState: Int64 = engineState[12]
    engineState[12] += lo
    // unsigned carry: the low counter word wrapped past 2^32 iff its unsigned value decreased
    decreased        if ((engineState[12] & 0xffffffffL) < (oldState & 0xffffffffL))        {
            engineState[13]++;
        }
    }

    public func retreatCounter(diff: Int64) {
    let hi: Int64 = (diff >>> 32).toInt64()
    let lo: Int64 = diff.toInt64()
    if (hi != 0)        {
            if ((engineState[13] & 0xffffffffL) >= (hi & 0xffffffffL))
            {
                engineState[13] -= hi;
            }
            else
            {
                throw new IllegalStateException("attempt to reduce counter past zero.") {
        ;
            }
    }
    if ((engineState[12] & 0xffffffffL) >= (lo & 0xffffffffL)) {
        engineState[12] -= lo
    }
    else        {
            if (engineState[13] != 0)
            {
                --engineState[13];
                engineState[12] -= lo;
            }
            else
            {
                throw new IllegalStateException("attempt to reduce counter past zero.");
            }
        }
    }

    public func getCounter(): Int64 {
    return ((long)engineState[13] << 32) | (engineState[12] & 0xffffffffL)
    }

    public func resetCounter() {
    engineState[12] = engineState[13] = 0
    }

    public func setKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    if (keyBytes != null)        {
            if ((keyBytes.size != 16) && (keyBytes.size != 32))
            {
                throw new IllegalArgumentException(getAlgorithmName() + " requires 128 bit or 256 bit key");
            }

            packTauOrSigma(keyBytes.size, engineState, 0);

            // Key
            Pack.littleEndianToInt(keyBytes, 0, engineState, 4, 4);
            Pack.littleEndianToInt(keyBytes, keyBytes.size - 16, engineState, 8, 4) {
    }
    // IV
    // IV
    Pack.littleEndianToInt(ivBytes, 0, engineState, 14, 2)
    }

    public func generateKeyStream(output: Array<Int8>) {
    chachaCore(rounds, engineState, x)
    Pack.intToLittleEndian(x, output, 0)
    }

    static public func chachaCore(rounds: Int64, input: Array<Int64>, x: Array<Int64>) {
    if (input.size != 16)        {
            throw new IllegalArgumentException() {
    }
    if (x.size != 16)        {
            throw new IllegalArgumentException() {
    }
    if (rounds % 2 != 0)        {
            throw new IllegalArgumentException("Number of rounds must be even") {
    }
    let x00: Int64 = input[ 0]
    let x01: Int64 = input[ 1]
    let x02: Int64 = input[ 2]
    let x03: Int64 = input[ 3]
    let x04: Int64 = input[ 4]
    let x05: Int64 = input[ 5]
    let x06: Int64 = input[ 6]
    let x07: Int64 = input[ 7]
    let x08: Int64 = input[ 8]
    let x09: Int64 = input[ 9]
    let x10: Int64 = input[10]
    let x11: Int64 = input[11]
    let x12: Int64 = input[12]
    let x13: Int64 = input[13]
    let x14: Int64 = input[14]
    let x15: Int64 = input[15]
    var i = rounds
    while (i > 0) {
        x00 += x04
        x12 = Integers.rotateLeft(x12 ^ x00, 16)
        x08 += x12
        x04 = Integers.rotateLeft(x04 ^ x08, 12)
        x00 += x04
        x12 = Integers.rotateLeft(x12 ^ x00, 8)
        x08 += x12
        x04 = Integers.rotateLeft(x04 ^ x08, 7)
        x01 += x05
        x13 = Integers.rotateLeft(x13 ^ x01, 16)
        x09 += x13
        x05 = Integers.rotateLeft(x05 ^ x09, 12)
        x01 += x05
        x13 = Integers.rotateLeft(x13 ^ x01, 8)
        x09 += x13
        x05 = Integers.rotateLeft(x05 ^ x09, 7)
        x02 += x06
        x14 = Integers.rotateLeft(x14 ^ x02, 16)
        x10 += x14
        x06 = Integers.rotateLeft(x06 ^ x10, 12)
        x02 += x06
        x14 = Integers.rotateLeft(x14 ^ x02, 8)
        x10 += x14
        x06 = Integers.rotateLeft(x06 ^ x10, 7)
        x03 += x07
        x15 = Integers.rotateLeft(x15 ^ x03, 16)
        x11 += x15
        x07 = Integers.rotateLeft(x07 ^ x11, 12)
        x03 += x07
        x15 = Integers.rotateLeft(x15 ^ x03, 8)
        x11 += x15
        x07 = Integers.rotateLeft(x07 ^ x11, 7)
        x00 += x05
        x15 = Integers.rotateLeft(x15 ^ x00, 16)
        x10 += x15
        x05 = Integers.rotateLeft(x05 ^ x10, 12)
        x00 += x05
        x15 = Integers.rotateLeft(x15 ^ x00, 8)
        x10 += x15
        x05 = Integers.rotateLeft(x05 ^ x10, 7)
        x01 += x06
        x12 = Integers.rotateLeft(x12 ^ x01, 16)
        x11 += x12
        x06 = Integers.rotateLeft(x06 ^ x11, 12)
        x01 += x06
        x12 = Integers.rotateLeft(x12 ^ x01, 8)
        x11 += x12
        x06 = Integers.rotateLeft(x06 ^ x11, 7)
        x02 += x07
        x13 = Integers.rotateLeft(x13 ^ x02, 16)
        x08 += x13
        x07 = Integers.rotateLeft(x07 ^ x08, 12)
        x02 += x07
        x13 = Integers.rotateLeft(x13 ^ x02, 8)
        x08 += x13
        x07 = Integers.rotateLeft(x07 ^ x08, 7)
        x03 += x04
        x14 = Integers.rotateLeft(x14 ^ x03, 16)
        x09 += x14
        x04 = Integers.rotateLeft(x04 ^ x09, 12)
        x03 += x04
        x14 = Integers.rotateLeft(x14 ^ x03, 8)
        x09 += x14
        x04 = Integers.rotateLeft(x04 ^ x09, 7)
        i -= 2
    }
    x[ 0] = x00 + input[ 0]
    x[ 1] = x01 + input[ 1]
    x[ 2] = x02 + input[ 2]
    x[ 3] = x03 + input[ 3]
    x[ 4] = x04 + input[ 4]
    x[ 5] = x05 + input[ 5]
    x[ 6] = x06 + input[ 6]
    x[ 7] = x07 + input[ 7]
    x[ 8] = x08 + input[ 8]
    x[ 9] = x09 + input[ 9]
    x[10] = x10 + input[10]
    x[11] = x11 + input[11]
    x[12] = x12 + input[12]
    x[13] = x13 + input[13]
    x[14] = x14 + input[14]
    x[15] = x15 + input[15]
    }

}