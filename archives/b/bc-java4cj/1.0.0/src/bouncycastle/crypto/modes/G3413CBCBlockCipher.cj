// G3413CBCBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.G3413CBCBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class G3413CBCBlockCipher {

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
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
                cipher.init(forEncryption, ivParam.getParameters());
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
                cipher.init(forEncryption, params) {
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
    this.m = blockSize
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/CBC"
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    return (if((forEncryption)) { encrypt(in, inOff, out, outOff) } else { decrypt(in, inOff, out, outOff) })
    }

    public func encrypt(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let msb: Array<Int8> = GOST3413CipherUtil.MSB(R, blockSize)
    let input: Array<Int8> = GOST3413CipherUtil.copyFromInput(in, blockSize, inOff)
    let sum: Array<Int8> = GOST3413CipherUtil.sum(input, msb)
    let c: Array<Int8> = Array<Int8>(sum.size)
    cipher.processBlock(sum, 0, c, 0)
    Array::copyOf(c,  c.size)
    if (out.size > (outOff + sum.size))        {
            generateR(c) {
    }
    return c.size
    }

    public func decrypt(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    let msb: Array<Int8> = GOST3413CipherUtil.MSB(R, blockSize)
    let input: Array<Int8> = GOST3413CipherUtil.copyFromInput(in, blockSize, inOff)
    let c: Array<Int8> = Array<Int8>(input.size)
    cipher.processBlock(input, 0, c, 0)
    let sum: Array<Int8> = GOST3413CipherUtil.sum(c, msb)
    Array::copyOf(sum,  sum.size)
    if (out.size > (outOff + sum.size))        {
            generateR(input) {
    }
    return sum.size
    }

    public func generateR(C: Array<Int8>) {
    let buf: Array<Int8> = GOST3413CipherUtil.LSB(R, m - blockSize)
    Array::copyOf(buf,  buf.size)
    Array::copyOf(C,  m - buf.size)
    }

    public func reset() {
    if (initialized)        {
            Array::copyOf(R_init,  R_init.size);
            cipher.reset() {
    }
    }

}