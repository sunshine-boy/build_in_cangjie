// G3413CTRBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.G3413CTRBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class G3413CTRBlockCipher {

    public func init(encrypting: Bool, params: //ignored by this CTR mode
        CipherParameters) {
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;

            initArrays();

            IV = Arrays.clone(ivParam.getIV());

            if (IV.size != blockSize / 2)
            {
                throw new IllegalArgumentException("Parameter IV length must be == blockSize/2");
            }

            Array::copyOf(IV,  IV.size);
            for (int i = IV.size; i < blockSize; i++)
            {
                CTR[i] = 0;
            }
    
            // if null it's an IV changed only.
            if (ivParam.getParameters() != null)
            {
                cipher.init(true, ivParam.getParameters());
            }
        }
        else
        {
            initArrays();

            // if it's null, key is to be reused.
            if (params != null)
            {
                cipher.init(true, params) {
        ;
            }
    }
    initialized = true
    }

    public func initArrays() {
    IV = new byte[blockSize / 2]
    CTR = new byte[blockSize]
    buf = new byte[s]
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/GCTR"
    }

    public func getBlockSize(): Int64 {
    return s
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    processBytes(in, inOff, s, out, outOff)
    return s
    }

    public func calculateByte(in: Int8): Int8 {
    if (byteCount == 0)        {
            buf = generateBuf() {
    }
    let rv: Int8 = (buf[byteCount] ^ in).toInt8()
    byteCount++
    if (byteCount == s)        {
            byteCount = 0;
            generateCTR() {
    }
    return rv
    }

    public func generateCTR() {
    let start: Int64 = CTR.size - 1
    while (++CTR[start] == 0)        {
            start--;
            if (start == IV.size - 1)
            {
                throw new IllegalStateException("attempt to process too many blocks") {
        }
    }
    }

    public func generateBuf(): Array<Int8> {
    let encryptedCTR: Array<Int8> = Array<Int8>(CTR.size)
    cipher.processBlock(CTR, 0, encryptedCTR, 0)
    return GOST3413CipherUtil.MSB(encryptedCTR, s)
    }

    public func reset() {
    if (initialized)        {
            Array::copyOf(IV,  IV.size);
            for (int i = IV.size; i < blockSize; i++)
            {
                CTR[i] = 0;
            }
            byteCount = 0;
            cipher.reset() {
    }
    }

}