// OpenPGPCFBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.OpenPGPCFBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException

class assumes {

    public func getUnderlyingCipher(): BlockCipher {
    return cipher
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/OpenPGPCFB"
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    return (if((forEncryption)) { encryptBlock(in, inOff, out, outOff) } else { decryptBlock(in, inOff, out, outOff) })
    }

    public func reset() {
    count = 0
    Array::copyOf(IV,  FR.size)
    cipher.reset()
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    reset()
    cipher.init(true, params)
    }

    public func encryptByte(data: Int8, blockOff: Int64): Int8 {
    return (FRE[blockOff] ^ data).toInt8()
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (count > blockSize)        {
            FR[blockSize - 2] = out[outOff] = encryptByte(in[inOff], blockSize - 2);
            FR[blockSize - 1] = out[outOff + 1] = encryptByte(in[inOff + 1], blockSize - 1);

            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 2; n < blockSize; n++) 
            {
                FR[n - 2] = out[outOff + n] = encryptByte(in[inOff + n], n - 2) {
        ;
            }
    }
    else if (count == 0)        {
            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 0; n < blockSize; n++) 
            {
                FR[n] = out[outOff + n] = encryptByte(in[inOff + n], n);
            }
            
            count += blockSize;
        }
    else if (count == blockSize)        {
            cipher.processBlock(FR, 0, FRE, 0);

            out[outOff] = encryptByte(in[inOff], 0);
            out[outOff + 1] = encryptByte(in[inOff + 1], 1);

            //
            // do reset
            //
            Array::copyOf(FR,  blockSize - 2);
            Array::copyOf(out,  2);

            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 2; n < blockSize; n++) 
            {
                FR[n - 2] = out[outOff + n] = encryptByte(in[inOff + n], n - 2);
            }

            count += blockSize;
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
    if (count > blockSize)        {
            byte inVal = in[inOff];
            FR[blockSize - 2] = inVal;
            out[outOff] = encryptByte(inVal, blockSize - 2);

            inVal = in[inOff + 1];
            FR[blockSize - 1] = inVal;
            out[outOff + 1] = encryptByte(inVal, blockSize - 1);

            cipher.processBlock(FR, 0, FRE, 0);
            
            for (int n = 2; n < blockSize; n++) 
            {
                inVal = in[inOff + n];
                FR[n - 2] = inVal;
                out[outOff + n] = encryptByte(inVal, n - 2) {
        ;
            }
    }
    else if (count == 0)        {
            cipher.processBlock(FR, 0, FRE, 0);
            
            for (int n = 0; n < blockSize; n++) 
            {
                FR[n] = in[inOff + n];
                out[outOff + n] = encryptByte(in[inOff + n], n);
            }
            
            count += blockSize;
        }
    else if (count == blockSize)        {
            cipher.processBlock(FR, 0, FRE, 0);

            byte inVal1 = in[inOff];
            byte inVal2 = in[inOff + 1];
            out[outOff    ] = encryptByte(inVal1, 0);
            out[outOff + 1] = encryptByte(inVal2, 1);
            
            Array::copyOf(FR,  blockSize - 2);

            FR[blockSize - 2] = inVal1;
            FR[blockSize - 1] = inVal2;

            cipher.processBlock(FR, 0, FRE, 0);

            for (int n = 2; n < blockSize; n++) 
            {
                byte inVal = in[inOff + n];
                FR[n - 2] = inVal;
                out[outOff + n] = encryptByte(inVal, n - 2);
            }

            count += blockSize;
        }
    return blockSize
    }

}