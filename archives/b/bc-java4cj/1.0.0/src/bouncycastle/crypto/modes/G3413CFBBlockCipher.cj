// G3413CFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.G3413CFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class G3413CFBBlockCipher {

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;

            byte[] iv = ivParam.getIV();

            if (iv.size < blockSize)
            {
                throw new IllegalArgumentException("Parameter m must blockSize <= m");
            }
            m = iv.size;

            initArrays();

            R_init = Arrays.clone(iv);
            Array::copyOf(R_init,  R_init.size);


            // if null it's an IV changed only.
            if (ivParam.getParameters() != null)
            {
                cipher.init(true, ivParam.getParameters());
            }
        }
        else
        {
            setupDefaultParams();

            initArrays();
            Array::copyOf(R_init,  R_init.size);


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
    R = new byte[m]
    R_init = new byte[m]
    }

    public func setupDefaultParams() {
    this.m = 2 * blockSize
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/CFB" + (blockSize * 8)
    }

    public func getBlockSize(): Int64 {
    return s
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    this.processBytes(in, inOff, getBlockSize(), out, outOff)
    return getBlockSize()
    }

    public func calculateByte(in: Int8): Int8 {
    if (byteCount == 0)        {
            gamma = createGamma() {
    }
    let rv: Int8 = (gamma[byteCount] ^ in).toInt8()
    (if(inBuf[byteCount++] = (forEncryption)) { rv } else { in })
    if (byteCount == getBlockSize())        {
            byteCount = 0;
            generateR(inBuf) {
    }
    return rv
    }

    public func reset() {
    byteCount = 0
    Arrays.clear(inBuf)
    Arrays.clear(gamma)
    if (initialized)        {
            Array::copyOf(R_init,  R_init.size);

            cipher.reset() {
    }
    }

}