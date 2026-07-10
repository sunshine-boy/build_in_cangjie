// CBCBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.CBCBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DefaultMultiBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays

class CBCBlockCipher {

    static public func newInstance(cipher: BlockCipher): CBCModeCipher {
    return CBCBlockCipher(cipher)
    }

    public func getUnderlyingCipher(): BlockCipher {
    return cipher
    }

    public func init(encrypting: Bool, params: CipherParameters) {
    let oldEncrypting: Bool = this.encrypting
    this.encrypting = encrypting
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;
            byte[] iv = ivParam.getIV();

            if (iv.size != blockSize)
            {
                throw new IllegalArgumentException("initialisation vector must be the same length as block size");
            }

            Array::copyOf(iv,  iv.size);

            params = ivParam.getParameters() {
    }
    else        {
            IV.fill((byte)0);
        }
    reset()
    // if null it's an IV changed only (key is to be reused).
    reused).        if (params != null)        {
            cipher.init(encrypting, params);
        }
    else if (oldEncrypting != encrypting)        {
            throw new IllegalArgumentException("cannot change encrypting state without providing key.");
        }
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/CBC"
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    return (if((encrypting)) { encryptBlock(in, inOff, out, outOff) } else { decryptBlock(in, inOff, out, outOff) })
    }

    public func reset() {
    Array::copyOf(IV,  IV.size)
    cbcNextV.fill((byte)0)
    cipher.reset()
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    // * XOR the cbcV and the input,
         * then encrypt the cbcV
    // for (int i = 0; i < blockSize; i++)        {
            cbcV[i] ^= in[inOff + i];
        }
    let length: Int64 = cipher.processBlock(cbcV, 0, out, outOff)
    // * copy ciphertext to cbcV
    // System.arraycopy(out, outOff, cbcV, 0, cbcV.length);
    return length
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    Array::copyOf(in,  blockSize)
    let length: Int64 = cipher.processBlock(in, inOff, out, outOff)
    // * XOR the cbcV and the output
    // for (int i = 0; i < blockSize; i++)        {
            out[outOff + i] ^= cbcV[i];
        }
    // * swap the back up buffer into next position
    // byte[]  tmp;
    tmp = cbcV
    cbcV = cbcNextV
    cbcNextV = tmp
    return length
    }

}