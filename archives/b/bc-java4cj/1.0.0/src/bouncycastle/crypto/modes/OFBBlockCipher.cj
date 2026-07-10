// OFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.OFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV

class OFBBlockCipher {

    public func init(encrypting: Bool, params: //ignored by this OFB mode
        CipherParameters) {
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;
            byte[]      iv = ivParam.getIV();

            if (iv.size < IV.size)
            {
                // prepend the supplied IV with zeros (per FIPS PUB 81)
                Array::copyOf(iv,  iv.size); 
                for (int i = 0; i < IV.size - iv.size; i++)
                {
                    IV[i] = 0;
                }
            }
            else
            {
                Array::copyOf(iv,  IV.size);
            }

            reset();

            // if null it's an IV changed only.
            if (ivParam.getParameters() != null)
            {
                cipher.init(true, ivParam.getParameters());
            }
        }
        else
        {
            reset();

            // if it's null, key is to be reused.
            if (params != null)
            {
                cipher.init(true, params) {
        ;
            }
    }
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/OFB" + (blockSize * 8)
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    processBytes(in, inOff, blockSize, out, outOff)
    return blockSize
    }

    public func reset() {
    Array::copyOf(IV,  IV.size)
    byteCount = 0
    cipher.reset()
    }

    public func calculateByte(in: Int8): Int8 {
    if (byteCount == 0)        {
            cipher.processBlock(ofbV, 0, ofbOutV, 0) {
    }
    let rv: Int8 = (ofbOutV[byteCount++] ^ in).toInt8()
    if (byteCount == blockSize)        {
            byteCount = 0;

            Array::copyOf(ofbV,  ofbV.size - blockSize);
            System.arraycopy(ofbOutV, 0, ofbV, ofbV.size - blockSize, blockSize) {
    }
    return rv
    }

}