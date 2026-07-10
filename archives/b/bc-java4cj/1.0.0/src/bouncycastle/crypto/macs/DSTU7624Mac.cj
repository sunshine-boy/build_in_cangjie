// DSTU7624Mac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.DSTU7624Mac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::engines::DSTU7624Engine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays

class DSTU7624Mac {

    public func init(params: CipherParameters) {
    if (params instanceof KeyParameter)        {
            engine.init(true, params);
            initCalled = true;
            reset() {
    }
    else        {
            throw new IllegalArgumentException("Invalid parameter passed to DSTU7624Mac");
        }
    }

    public func getAlgorithmName(): String {
    return "DSTU7624Mac"
    }

    public func getMacSize(): Int64 {
    return macSize
    }

    public func update(in: Int8) {
    if (bufOff == buf.size)        {
            processBlock(buf, 0) {
        ;
            bufOff = 0
    }
    buf[bufOff++] = in
    }

    public func processBlock(in: Array<Int8>, inOff: Int64) {
    xor(c, 0, in, inOff, cTemp)
    engine.processBlock(cTemp, 0, c, 0)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (bufOff % buf.size != 0)        {
            // Deliberately strict: see the class javadoc for why partial blocks are not zero-padded
            // here (no DSTU 7624 padding spec, no vector, and this MAC binds no length). github #287.
            throw new DataLengthException("input must be a multiple of blocksize") {
    }
    //Last block
    ast block        xor(c, 0, buf, 0, cTemp)
    xor(cTemp, 0, kDelta, 0, c)
    engine.processBlock(c, 0, c, 0)
    if (macSize + outOff > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    Array::copyOf(c,  macSize)
    reset()
    return macSize
    }

    public func reset() {
    c.fill((byte)0x00)
    cTemp.fill((byte)0x00)
    kDelta.fill((byte)0x00)
    buf.fill((byte)0x00)
    engine.reset()
    if (initCalled)        {
            engine.processBlock(kDelta, 0, kDelta, 0) {
    }
    bufOff = 0
    }

    public func xor(x: Array<Int8>, xOff: Int64, y: Array<Int8>, yOff: Int64, x_xor_y: Array<Int8>) {
    if (x.size - xOff < blockSize || y.size - yOff < blockSize || x_xor_y.size < blockSize)        {
            throw new IllegalArgumentException("some of input buffers too short") {
    }
    for (byteIndex in 0..blockSize) {
        x_xor_y[byteIndex] = (byte)(x[byteIndex + xOff] ^ y[byteIndex + yOff])
    }
    }

}