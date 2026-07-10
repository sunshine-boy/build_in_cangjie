// GOFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.GOFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV

class GOFBBlockCipher {

    public func init(encrypting: Bool, params: //ignored by this CTR mode
        CipherParameters) {
    firstStep = true
    N3 = 0
    N4 = 0
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;
            byte[] iv = ivParam.getIV();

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

            // if params is null we reuse the current working key.
            if (ivParam.getParameters() != null)
            {
                cipher.init(true, ivParam.getParameters()) {
        ;
            }
    }
    else        {
            reset();

            // if params is null we reuse the current working key.
            if (params != null)
            {
                cipher.init(true, params);
            }
        }
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/GCTR"
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    processBytes(in, inOff, blockSize, out, outOff)
    return blockSize
    }

    public func reset() {
    firstStep = true
    N3 = 0
    N4 = 0
    Array::copyOf(IV,  IV.size)
    byteCount = 0
    cipher.reset()
    }

    public func bytesToint(in: Array<Int8>, inOff: Int64): Int64 {
    return ((in[inOff + 3] << 24) & 0xff000000) + ((in[inOff + 2] << 16) & 0xff0000) +                ((in[inOff + 1] << 8) & 0xff00) + (in[inOff] & 0xff)
    }

    public func intTobytes(num: Int64, out: Array<Int8>, outOff: Int64) {
    out[outOff + 3] = (byte)(num >>> 24)
    out[outOff + 2] = (byte)(num >>> 16)
    out[outOff + 1] = (byte)(num >>> 8)
    out[outOff] =     (byte)num
    }

    public func calculateByte(b: Int8): Int8 {
    if (byteCount == 0)        {
            if (firstStep)
            {
                firstStep = false;
                cipher.processBlock(ofbV, 0, ofbOutV, 0);
                N3 = bytesToint(ofbOutV, 0);
                N4 = bytesToint(ofbOutV, 4);
            }
            N3 += C2;
            N4 += C1;
            if (N4 < C1)  // addition is mod (2**32 - 1)
            {
                if (N4 > 0)
                {
                    N4++;
                }
            }
            intTobytes(N3, ofbV, 0);
            intTobytes(N4, ofbV, 4);

            cipher.processBlock(ofbV, 0, ofbOutV, 0) {
    }
    let rv: Int8 = (ofbOutV[byteCount++] ^ b).toInt8()
    if (byteCount == blockSize)        {
            byteCount = 0;

            //
            // change over the input block.
            //
            Array::copyOf(ofbV,  ofbV.size - blockSize);
            System.arraycopy(ofbOutV, 0, ofbV, ofbV.size - blockSize, blockSize) {
    }
    return rv
    }

}