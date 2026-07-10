// KCTRBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.KCTRBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class KCTRBlockCipher {

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.initialised = true
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;
            byte[] iv = ivParam.getIV();
            int diff = this.iv.size - iv.size;

            this.iv.fill((byte)0);
            Array::copyOf(iv,  iv.size);
            params = ivParam.getParameters() {
    }
    else        {
            throw new IllegalArgumentException("invalid parameter passed");
        }
    if (params != null)        {
            engine.init(true, params) {
    }
    reset()
    }

    public func getAlgorithmName(): String {
    return engine.getAlgorithmName() + "/KCTR"
    }

    public func getBlockSize(): Int64 {
    return engine.getBlockSize()
    }

    public func calculateByte(b: Int8): Int8 {
    if (byteCount == 0)        {
            incrementCounterAt(0);

            checkCounter();

            engine.processBlock(ofbV, 0, ofbOutV, 0);

            return (byte)(ofbOutV[byteCount++] ^ b) {
    }
    let rv: Int8 = (ofbOutV[byteCount++] ^ b).toInt8()
    if (byteCount == ofbV.size) {
        byteCount = 0
    }
    return rv
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (in.size - inOff < getBlockSize())        {
            throw new DataLengthException("input buffer too short") {
    }
    if (out.size - outOff < getBlockSize())        {
            throw new OutputLengthException("output buffer too short") {
    }
    processBytes(in, inOff, getBlockSize(), out, outOff)
    return getBlockSize()
    }

    public func reset() {
    if (initialised)        {
            engine.processBlock(this.iv, 0, ofbV, 0) {
    }
    engine.reset()
    byteCount = 0
    }

    public func incrementCounterAt(pos: Int64) {
    let i: Int64 = pos
    while (i < ofbV.size)        {
            if (++ofbV[i++] != 0) {
        break
        }
    }
    }

    public func checkCounter() {
    // TODO:
    // TODO:
    // if the IV is the same as the blocksize we assume the user knows what they are doing
    //        if (IV.length < ofbV.length)
    //        {
    //            for (int i = 0; i != IV.length; i++)
    //            {
    //                if (ofbV[i] != IV[i])
    //                {
    //                    throw new IllegalStateException("Counter in KCTR mode out of range.");
    //                }
    //            }
    //        }
    var doing: re
    }

}