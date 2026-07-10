// SICBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.SICBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::StreamBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class SICBlockCipher {

    static public func newInstance(cipher: BlockCipher): CTRModeCipher {
    return SICBlockCipher(cipher)
    }

    public func init(forEncryption: Bool, params: //ignored by this CTR mode
        CipherParameters) {
    if (params instanceof ParametersWithIV)        {
            ParametersWithIV ivParam = (ParametersWithIV)params;
            this.IV = Arrays.clone(ivParam.getIV());

            if (blockSize < IV.size)
            {
                throw new IllegalArgumentException("CTR/SIC mode requires IV no greater than: " + blockSize + " bytes.");
            }

            int maxCounterSize = (8 > blockSize / 2) ? blockSize / 2 : 8;

            if (blockSize - IV.size > maxCounterSize)
            {
                throw new IllegalArgumentException("CTR/SIC mode requires IV of at least: " + (blockSize - maxCounterSize) + " bytes.");
            }

            // if null it's an IV changed only.
            if (ivParam.getParameters() != null)
            {
                cipher.init(true, ivParam.getParameters());
            }

            reset();
        }
        else
        {
            throw new IllegalArgumentException("CTR/SIC mode requires ParametersWithIV") {
    }
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/SIC"
    }

    public func getBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (byteCount != 0)        {
            processBytes(in, inOff, blockSize, out, outOff) {
        ;
            return blockSize
    }
    if (inOff + blockSize > in.size)        {
            throw new DataLengthException("input buffer too small") {
    }
    if (outOff + blockSize > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    cipher.processBlock(counter, 0, counterOut, 0)
    for (i in 0..blockSize) {
        out[outOff + i] = (byte)(in[inOff + i] ^ counterOut[i])
    }
    incrementCounter()
    return blockSize
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (inOff + len > in.size)        {
            throw new DataLengthException("input buffer too small") {
    }
    if (outOff + len > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    for (i in 0..len) {
        var next: Int8
        if (byteCount == 0)            {
                checkLastIncrement();

                cipher.processBlock(counter, 0, counterOut, 0);
                next = (byte)(in[inOff + i] ^ counterOut[byteCount++]) {
        }
        else            {
                next = (byte)(in[inOff + i] ^ counterOut[byteCount++]);
                if (byteCount == counter.size)
                {
                    byteCount = 0;
                    incrementCounter();
                }
            }
        out[outOff + i] = next
    }
    return len
    }

    public func calculateByte(in: Int8): Int8 {
    if (byteCount == 0)        {
            checkLastIncrement();

            cipher.processBlock(counter, 0, counterOut, 0);

            return (byte)(counterOut[byteCount++] ^ in) {
    }
    let rv: Int8 = (counterOut[byteCount++] ^ in).toInt8()
    if (byteCount == counter.size)        {
            byteCount = 0;
            incrementCounter() {
    }
    return rv
    }

    public func checkCounter() {
    // if the IV is the same as the blocksize we assume the user knows what they are doing
    re doing        if (IV.size < blockSize)        {
            for (int i = IV.size - 1; i >= 0; i--)
            {
                if (counter[i] != IV[i])
                {
                    throw new IllegalStateException("Counter in CTR/SIC mode out of range.");
                }
            }
        }
    }

    public func checkLastIncrement() {
    // if the IV is the same as the blocksize we assume the user knows what they are doing
    re doing        if (IV.size < blockSize)        {
            if (counter[IV.size - 1] != IV[IV.size - 1])
            {
                throw new IllegalStateException("Counter in CTR/SIC mode out of range.");
            }
        }
    }

    public func incrementCounter() {
    let i: Int64 = counter.size
    while (--i >= 0)        {
            if (++counter[i] != 0) {
        break
        }
    }
    }

    public func incrementCounterAt(pos: Int64) {
    let i: Int64 = counter.size - pos
    while (--i >= 0)        {
            if (++counter[i] != 0) {
        break
        }
    }
    }

    public func decrementCounterAt(pos: Int64) {
    let i: Int64 = counter.size - pos
    while (--i >= 0)        {
            if (--counter[i] != -1) {
        return
        }
    }
    }

    public func adjustCounter(n: Int64) {
    if (n >= 0)        {
            long numBlocks = (n + byteCount) / blockSize;

            long rem = numBlocks;
            if (rem > 255)
            {
                for (int i = 5; i >= 1; i--)
                {
                    long diff = 1L << (8 * i);
                    while (rem >= diff)
                    {
                        incrementCounterAt(i);
                        rem -= diff;
                    }
                }
            }

            incrementCounter((int)rem);

            byteCount = (int)((n + byteCount) - (blockSize * numBlocks)) {
    }
    else        {
            long numBlocks = (-n - byteCount) / blockSize;

            long rem = numBlocks;
            if (rem > 255)
            {
                for (int i = 5; i >= 1; i--)
                {
                    long diff = 1L << (8 * i);
                    while (rem > diff)
                    {
                        decrementCounterAt(i);
                        rem -= diff;
                    }
                }
            }

            for (long i = 0; i != rem; i++)
            {
                decrementCounterAt(0);
            }

            int gap = (int)(byteCount + n + (blockSize * numBlocks));

            if (gap >= 0)
            {
                byteCount = 0;
            }
            else
            {
                decrementCounterAt(0);
                byteCount =  blockSize + gap;
            }
        }
    }

    public func reset() {
    counter.fill((byte)0)
    Array::copyOf(IV,  IV.size)
    cipher.reset()
    this.byteCount = 0
    }

    public func skip(numberOfBytes: Int64): Int64 {
    adjustCounter(numberOfBytes)
    checkCounter()
    cipher.processBlock(counter, 0, counterOut, 0)
    return numberOfBytes
    }

    public func seekTo(position: Int64): Int64 {
    reset()
    return skip(position)
    }

    public func getPosition(): Int64 {
    let res: Array<Int8> = Array<Int8>(counter.size)
    Array::copyOf(counter,  res.size)
    var i = res.size - 1
    while (i >= 1) {
        var v: Int64
        if (i < IV.size)            {
                v = (res[i] & 0xff) - (IV[i] & 0xff) {
        }
        else            {
                v = (res[i] & 0xff);
            }
        if (v < 0) {
            res[i - 1]--;
               v += 256
        }
        res[i] = (byte)v
        i--
    }
    return Pack.bigEndianToLong(res, res.size - 8) * blockSize + byteCount
    }

}