// CFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.CFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class CFBBlockCipher {

    static public func newInstance(cipher: BlockCipher, blockSize: Int64): CFBModeCipher {
    return CFBBlockCipher(cipher, blockSize)
    }

    public func init(encrypting: Bool, params: CipherParameters) {
    this.encrypting = encrypting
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
    return cipher.getAlgorithmName() + "/CFB" + (blockSize * 8)
    }

    public func calculateByte(in: Int8): Int8 {
    return (if((encrypting)) { encryptByte(in) } else { decryptByte(in) })
    }

    public func encryptByte(in: Int8): Int8 {
    if (byteCount == 0)        {
            cipher.processBlock(cfbV, 0, cfbOutV, 0) {
    }
    let rv: Int8 = (cfbOutV[byteCount] ^ in).toInt8()
    inBuf[byteCount++] = rv
    if (byteCount == blockSize)        {
            byteCount = 0;

            Array::copyOf(cfbV,  cfbV.size - blockSize);
            System.arraycopy(inBuf, 0, cfbV, cfbV.size - blockSize, blockSize) {
    }
    return rv
    }

    public func decryptByte(in: Int8): Int8 {
    if (byteCount == 0)        {
            cipher.processBlock(cfbV, 0, cfbOutV, 0) {
    }
    inBuf[byteCount] = in
    let rv: Int8 = (cfbOutV[byteCount++] ^ in).toInt8()
    if (byteCount == blockSize)        {
            byteCount = 0;

            Array::copyOf(cfbV,  cfbV.size - blockSize);
            System.arraycopy(inBuf, 0, cfbV, cfbV.size - blockSize, blockSize) {
    }
    return rv
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    processBytes(in, inOff, blockSize, out, outOff)
    return blockSize
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    processBytes(in, inOff, blockSize, out, outOff)
    return blockSize
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    processBytes(in, inOff, blockSize, out, outOff)
    return blockSize
    }

    public func getCurrentIV(): Array<Int8> {
    return Arrays.clone(cfbV)
    }

    public func reset() {
    Array::copyOf(IV,  IV.size)
    inBuf.fill((byte)0)
    byteCount = 0
    cipher.reset()
    }

}