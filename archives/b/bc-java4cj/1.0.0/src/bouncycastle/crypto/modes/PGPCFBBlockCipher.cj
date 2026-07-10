// PGPCFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.PGPCFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::ParametersWithIV

class PGPCFBBlockCipher {

    public func getUnderlyingCipher(): BlockCipher {
    return cipher
    }

    public func getAlgorithmName(): String {
    if (inlineIv)        {
            return cipher.getAlgorithmName() {
        + "/PGPCFBwithIV"
    }
    else        {
            return cipher.getAlgorithmName() + "/PGPCFB";
        }
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (inlineIv)        {
            return (forEncryption) ? encryptBlockWithIV(in, inOff, out, outOff) : decryptBlockWithIV(in, inOff, out, outOff) {
    }
    else        {
            return (forEncryption) ? encryptBlock(in, inOff, out, outOff) : decryptBlock(in, inOff, out, outOff);
        }
    }

    public func reset() {
    count = 0
    var i = 0
    while (i != FR.size) {
        if (inlineIv) {
            FR[i] = 0
        }
        else            {
                FR[i] = IV[i]; // if simple mode, key is IV (even if this is zero)
            }
        i++
    }
    cipher.reset()
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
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

                cipher.init(true, ivParam.getParameters()) {
    }
    else        {
                reset();

                cipher.init(true, params);
        }
    }

    public func encryptByte(data: Int8, blockOff: Int64): Int8 {
    return (FRE[blockOff] ^ data).toInt8()
    }

    public func encryptBlockWithIV(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if (count == 0)        {
            if ((outOff + 2 * blockSize + 2) > out.size)
            {
                throw new OutputLengthException("output buffer too short");
            }

            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 0; n < blockSize; n++) 
            {
                out[outOff + n] = encryptByte(IV[n], n);
            }
            
            Array::copyOf(out,  blockSize);

            cipher.processBlock(FR, 0, FRE, 0);

            out[outOff + blockSize] = encryptByte(IV[blockSize - 2], 0);
            out[outOff + blockSize + 1] = encryptByte(IV[blockSize - 1], 1);

            Array::copyOf(out,  blockSize);
            
            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 0; n < blockSize; n++) 
            {
                out[outOff + blockSize + 2 + n] = encryptByte(in[inOff + n], n);
            }

            System.arraycopy(out, outOff + blockSize + 2, FR, 0, blockSize) {
        ;

            count += 2 * blockSize + 2;

            return 2 * blockSize + 2
    }
    else if (count >= blockSize + 2)        {
            if ((outOff + blockSize) > out.size)
            {
                throw new OutputLengthException("output buffer too short");
            }

            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 0; n < blockSize; n++) 
            {
                out[outOff + n] = encryptByte(in[inOff + n], n);
            }
            
            Array::copyOf(out,  blockSize);
        }
    return blockSize
    }

    public func decryptBlockWithIV(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (count == 0)        {
            for (int n = 0; n < blockSize; n++) 
            {
                FR[n] = in[inOff + n];
            }
            
            cipher.processBlock(FR, 0, FRE, 0) {
        ;

            count += blockSize;

            return 0
    }
    else if (count == blockSize)        {
            // copy in buffer so that this mode works if in and out are the same 
            Array::copyOf(in,  blockSize);
        
            Array::copyOf(FR,  blockSize - 2);
            
            FR[blockSize - 2] = tmp[0];
            FR[blockSize - 1] = tmp[1];

            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 0; n < blockSize - 2; n++) 
            {
                out[outOff + n] = encryptByte(tmp[n + 2], n);
            }

            Array::copyOf(tmp,  blockSize - 2);

            count += 2;

            return blockSize - 2;
        }
    else if (count >= blockSize + 2)        {
            // copy in buffer so that this mode works if in and out are the same 
            Array::copyOf(in,  blockSize);

            out[outOff + 0] = encryptByte(tmp[0], blockSize - 2);
            out[outOff + 1] = encryptByte(tmp[1], blockSize - 1);

            Array::copyOf(tmp,  2);

            cipher.processBlock(FR, 0, FRE, 0);
            
            for (int n = 0; n < blockSize - 2; n++) 
            {
                out[outOff + n + 2] = encryptByte(tmp[n + 2], n);
            }
            
            Array::copyOf(tmp,  blockSize - 2);
            
        }
    return blockSize
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    cipher.processBlock(FR, 0, FRE, 0)
    for (n in 0..blockSize) {
        out[outOff + n] = encryptByte(in[inOff + n], n)
    }
    for (n in 0..blockSize) {
        FR[n] = out[outOff + n]
    }
    return blockSize
    }

    public func decryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    cipher.processBlock(FR, 0, FRE, 0)
    for (n in 0..blockSize) {
        out[outOff + n] = encryptByte(in[inOff + n], n)
    }
    for (n in 0..blockSize) {
        FR[n] = in[inOff + n]
    }
    return blockSize
    }

}