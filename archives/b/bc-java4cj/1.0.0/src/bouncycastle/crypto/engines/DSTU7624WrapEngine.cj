// DSTU7624WrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.DSTU7624WrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use std::collection

class DSTU7624WrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    if (param instanceof ParametersWithRandom)        {
            param = ((ParametersWithRandom)param).getParameters() {
    }
    this.forWrapping = forWrapping
    if (param instanceof KeyParameter)        {
            engine.init(forWrapping, param) {
    }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to DSTU7624WrapEngine");
        }
    }

    public func getAlgorithmName(): String {
    return "DSTU7624WrapEngine"
    }

    public func wrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (!forWrapping)        {
            throw new IllegalStateException("not set for wrapping") {
    }
    if ((inLen % engine.getBlockSize()) != 0)        {
            //Partial blocks not supported
            throw new DataLengthException("wrap data must be a multiple of " + engine.getBlockSize() + " bytes") {
    }
    if (inOff + inLen > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    let n: Int64 = 2 * (1 + inLen / engine.getBlockSize())
    // Defined in DSTU7624 standard
    let V: Int64 = (n - 1) * 6
    // Defined in DSTU7624 standard
    let wrappedBuffer: Array<Int8> = Array<Int8>(inLen + engine.getBlockSize())
    Array::copyOf(in,  inLen)
    Array::copyOf(wrappedBuffer,  engine.getBlockSize() / 2)
    Btemp.clear()
    let bHalfBlocksLen: Int64 = wrappedBuffer.size - engine.getBlockSize() / 2
    let bufOff: Int64 = engine.getBlockSize() / 2
    while (bHalfBlocksLen != 0)        {
            byte[] temp = new byte[engine.getBlockSize() / 2];
            Array::copyOf(wrappedBuffer,  engine.getBlockSize() / 2);

            Btemp.append(temp);

            bHalfBlocksLen -= engine.getBlockSize() / 2;
            bufOff += engine.getBlockSize() {
        / 2
    }
    for (j in 0..V) {
        Array::copyOf(B,  engine.getBlockSize() / 2)
        Array::copyOf(Btemp[0],  engine.getBlockSize() / 2)
        engine.processBlock(wrappedBuffer, 0, wrappedBuffer, 0)
        intToBytes(j + 1, intArray, 0)
        for (byteNum in 0..BYTES_IN_INTEGER) {
            wrappedBuffer[byteNum + engine.getBlockSize() / 2] ^= intArray[byteNum]
        }
        Array::copyOf(wrappedBuffer,  engine.getBlockSize() / 2)
        for (i in 0..n) {
            Array::copyOf(Btemp[i - 1],  engine.getBlockSize() / 2)
        }
        Array::copyOf(wrappedBuffer,  engine.getBlockSize() / 2)
    }
    Array::copyOf(B,  engine.getBlockSize() / 2)
    bufOff = engine.getBlockSize() / 2
    for (i in 0..n - 1) {
        Array::copyOf(Btemp[i],  engine.getBlockSize() / 2)
        bufOff += engine.getBlockSize() / 2
    }
    return wrappedBuffer
    }

    public func unwrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forWrapping)        {
            throw new IllegalStateException("not set for unwrapping") {
    }
    if ((inLen % engine.getBlockSize()) != 0)        {
            //Partial blocks not supported
            throw new DataLengthException("unwrap data must be a multiple of " + engine.getBlockSize() + " bytes") {
    }
    let n: Int64 = 2 * inLen / engine.getBlockSize()
    let V: Int64 = (n - 1) * 6
    let buffer: Array<Int8> = Array<Int8>(inLen)
    Array::copyOf(in,  inLen)
    let B: Array<Int8> = Array<Int8>(engine.getBlockSize() / 2)
    Array::copyOf(buffer,  engine.getBlockSize() / 2)
    Btemp.clear()
    let bHalfBlocksLen: Int64 = buffer.size - engine.getBlockSize() / 2
    let bufOff: Int64 = engine.getBlockSize() / 2
    while (bHalfBlocksLen != 0)        {
            byte[] temp = new byte[engine.getBlockSize() / 2];
            Array::copyOf(buffer,  engine.getBlockSize() / 2);

            Btemp.append(temp);

            bHalfBlocksLen -= engine.getBlockSize() / 2;
            bufOff += engine.getBlockSize() {
        / 2
    }
    for (j in 0..V) {
        Array::copyOf(Btemp[n - 2],  engine.getBlockSize() / 2)
        Array::copyOf(B,  engine.getBlockSize() / 2)
        intToBytes(V - j, intArray, 0)
        for (byteNum in 0..BYTES_IN_INTEGER) {
            buffer[byteNum + engine.getBlockSize() / 2] ^= intArray[byteNum]
        }
        engine.processBlock(buffer, 0, buffer, 0)
        Array::copyOf(buffer,  engine.getBlockSize() / 2)
        for (i in 0..n) {
            Array::copyOf(Btemp[n - i - 1],  engine.getBlockSize() / 2)
        }
        Array::copyOf(buffer,  engine.getBlockSize() / 2)
    }
    Array::copyOf(B,  engine.getBlockSize() / 2)
    bufOff = engine.getBlockSize() / 2
    for (i in 0..n - 1) {
        Array::copyOf(Btemp[i],  engine.getBlockSize() / 2)
        bufOff += engine.getBlockSize() / 2
    }
    Array::copyOf(buffer,  engine.getBlockSize())
    let wrappedBuffer: Array<Int8> = Array<Int8>(buffer.size - engine.getBlockSize())
    if (!Arrays.constantTimeAreEqual(checkSumArray, zeroArray))        {
            throw new InvalidCipherTextException("checksum failed") {
    }
    else        {
            Array::copyOf(buffer,  buffer.size - engine.getBlockSize());
        }
    return wrappedBuffer
    }

    public func intToBytes(number: Int64, outBytes: Array<Int8>, outOff: Int64) {
    outBytes[outOff + 3] = (byte)(number >> 24)
    outBytes[outOff + 2] = (byte)(number >> 16)
    outBytes[outOff + 1] = (byte)(number >> 8)
    outBytes[outOff] = (byte)number
    }

}