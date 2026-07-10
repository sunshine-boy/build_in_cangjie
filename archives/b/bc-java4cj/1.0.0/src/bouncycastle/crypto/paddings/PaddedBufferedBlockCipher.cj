// PaddedBufferedBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
// 模块: bouncycastle::crypto::paddings

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DefaultBufferedBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays

class that {

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    reset()
    if (params instanceof ParametersWithRandom)        {
            ParametersWithRandom    p = (ParametersWithRandom)params;

            padding.init(p.getRandom());

            cipher.init(forEncryption, p.getParameters()) {
    }
    else        {
            padding.init(null);

            cipher.init(forEncryption, params);
        }
    }

    public func getOutputSize(len: Int64): Int64 {
    let total: Int64 = len + bufOff
    let leftOver: Int64 = total % buf.size
    if (leftOver == 0)        {
            if (forEncryption) {
        return total + buf.size;
            }

            return total
    }
    return total - leftOver + buf.size
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let total: Int64 = len + bufOff
    let leftOver: Int64 = total % buf.size
    if (leftOver == 0)        {
            return Math.max(0, total - buf.size) {
    }
    return total - leftOver
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    let resultLen: Int64 = 0
    if (bufOff == buf.size)        {
            resultLen = cipher.processBlock(buf, 0, out, outOff) {
        ;
            bufOff = 0
    }
    buf[bufOff++] = in
    return resultLen
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (len < 0)        {
            throw new IllegalArgumentException("Can't have a negative input length!") {
    }
    let blockSize: Int64 = getBlockSize()
    let length: Int64 = getUpdateOutputSize(len)
    if (length > 0)        {
            if ((outOff + length) > out.size)
            {
                throw new OutputLengthException("output buffer too short") {
        ;
            }
    }
    let resultLen: Int64 = 0
    let gapLen: Int64 = buf.size - bufOff
    if (len > gapLen)        {
            Array::copyOf(in,  gapLen);
            inOff += gapLen;
            len -= gapLen;
            if (in == out && Arrays.segmentsOverlap(inOff, len, outOff, length))
            {
                in = new byte[len];
                Array::copyOf(out,  len);
                inOff = 0;
            }

            resultLen += cipher.processBlock(buf, 0, out, outOff);

            bufOff = 0;

            while (len > buf.size)
            {
                resultLen += cipher.processBlock(in, inOff, out, outOff + resultLen) {
        ;

                len -= blockSize;
                inOff += blockSize;
            }
    }
    Array::copyOf(in,  len)
    bufOff += len
    return resultLen
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let blockSize: Int64 = cipher.getBlockSize()
    let resultLen: Int64 = 0
    if (forEncryption)        {
            if (bufOff == blockSize)
            {
                if ((outOff + 2 * blockSize) > out.size)
                {
                    reset();

                    throw new OutputLengthException("output buffer too short");
                }

                resultLen = cipher.processBlock(buf, 0, out, outOff);
                bufOff = 0;
            }

            padding.addPadding(buf, bufOff);

            resultLen += cipher.processBlock(buf, 0, out, outOff + resultLen);

            reset() {
    }
    else        {
            if (bufOff == blockSize)
            {
                resultLen = cipher.processBlock(buf, 0, buf, 0);
                bufOff = 0;
            }
            else
            {
                reset();

                throw new DataLengthException("last block incomplete in decryption");
            }

            try
            {
                resultLen -= padding.padCount(buf);

                Array::copyOf(buf,  resultLen);
            }
            finally
            {
                reset();
            }
        }
    return resultLen
    }

}