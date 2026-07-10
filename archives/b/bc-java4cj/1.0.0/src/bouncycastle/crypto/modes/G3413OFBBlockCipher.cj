// G3413OFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.G3413OFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class G3413OFBBlockCipher {

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;

            byte[] iv = ivParam.getIV();

            if (iv.size < blockSize)
            {
                throw new IllegalArgumentException("Parameter m must blockSize <= m");
            }
            this.m = iv.size;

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
    return cipher.getAlgorithmName() + "/OFB"
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    processBytes(in, inOff, blockSize, out, outOff)
    return blockSize
    }

    public func calculateByte(in: Int8): Int8 {
    if (byteCount == 0)        {
            generateY() {
    }
    let rv: Int8 = (Y[byteCount] ^ in).toInt8()
    byteCount++
    if (byteCount == getBlockSize())        {
            byteCount = 0;
            generateR() {
    }
    return rv
    }

    public func generateY() {
    let msb: Array<Int8> = GOST3413CipherUtil.MSB(R, blockSize)
    cipher.processBlock(msb, 0, Y, 0)
    }

    public func generateR() {
    let buf: Array<Int8> = GOST3413CipherUtil.LSB(R, m - blockSize)
    Array::copyOf(buf,  buf.size)
    Array::copyOf(Y,  m - buf.size)
    }

    public func reset() {
    if (initialized)        {
            Array::copyOf(R_init,  R_init.size);
            Arrays.clear(Y);
            byteCount = 0;
            cipher.reset() {
    }
    }

}