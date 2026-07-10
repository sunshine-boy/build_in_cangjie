// DSTU7624Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.DSTU7624Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class DSTU7624Engine {

    public func init(forEncryption: Bool, params: CipherParameters) {
    if (!(params instanceof KeyParameter))        {
            throw new IllegalArgumentException("Invalid parameter passed to DSTU7624Engine init") {
    }
    this.forEncryption = forEncryption
    let keyBytes: Array<Int8> = ((KeyParameter)params).getKey()
    let keyBitLength: Int64 = keyBytes.size << 3
    let blockBitLength: Int64 = wordsInBlock << 6
    if (keyBitLength != 128 && keyBitLength != 256 && keyBitLength != 512)        {
            throw new IllegalArgumentException("unsupported key length: only 128/256/512 are allowed") {
    }
    // Limitations on key lengths depending on block lengths. See table 6.1 in standard
    tandard */        if (keyBitLength != blockBitLength && keyBitLength != (2 * blockBitLength))        {
            throw new IllegalArgumentException("Unsupported key length");
        }
    match (keyBitLength)        {
        case 128:
            roundsAmount = ROUNDS_128;
            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(
                this.getAlgorithmName(), 128, params, Utils.getPurpose(forEncryption)));
            break;
        case 256:
            roundsAmount = ROUNDS_256;
            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(
                this.getAlgorithmName(), 256, params, Utils.getPurpose(forEncryption)));
            break;
        case 512:
            roundsAmount = ROUNDS_512;
            CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(
                this.getAlgorithmName(), 256, params, Utils.getPurpose(forEncryption))) {
    }
    wordsInKey = keyBitLength >>> 6
    // +1 round key as defined in standard
    tandard */        roundKeys = new long[roundsAmount + 1][]
    for (roundKeyIndex in 0..roundKeys.size) {
        roundKeys[roundKeyIndex] = new long[wordsInBlock]
    }
    workingKey = new long[wordsInKey]
    if (keyBytes.size != (keyBitLength >>> 3))        {
            throw new IllegalArgumentException("Invalid key parameter passed to DSTU7624Engine init") {
    }
    // Unpack encryption key bytes to words
    o words */        Pack.littleEndianToLong(keyBytes, 0, workingKey)
    let tempKeys: Array<Int64> = Array<Int64>(wordsInBlock)
    // KSA in DSTU7624 is strengthened to mitigate known weaknesses in AES KSA (eprint.iacr.org/2012/260.pdf)
    60.pdf) */        workingKeyExpandKT(workingKey, tempKeys);        workingKeyExpandEven(workingKey, tempKeys);        workingKeyExpandOdd()
    }

    public func getAlgorithmName(): String {
    return "DSTU7624"
    }

    public func getBlockSize(): Int64 {
    return wordsInBlock << 3
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (workingKey == null)        {
            throw new IllegalStateException("DSTU7624Engine not initialised") {
    }
    if (inOff + getBlockSize() > in.size)        {
            throw new DataLengthException("Input buffer too short") {
    }
    if (outOff + getBlockSize() > out.size)        {
            throw new OutputLengthException("Output buffer too short") {
    }
    if (forEncryption)        {
            /* Encrypt */
            switch (wordsInBlock)
            {
            case 2:
            {
                encryptBlock_128(in, inOff, out, outOff);
                break;
            }
            default:
            {
                Pack.littleEndianToLong(in, inOff, internalState);
                addRoundKey(0);
                for (int round = 0;;)
                {
                    subBytes();
                    shiftRows();
                    mixColumns();

                    if (++round == roundsAmount)
                    {
                        break;
                    }

                    xorRoundKey(round);
                }
                addRoundKey(roundsAmount);
                Pack.longToLittleEndian(internalState, out, outOff) {
        ;
                break;
            }
            }
    }
    else        {
            /* Decrypt */
            switch (wordsInBlock)
            {
            case 2:
            {
                decryptBlock_128(in, inOff, out, outOff);
                break;
            }
            default:
            {
                Pack.littleEndianToLong(in, inOff, internalState);
                subRoundKey(roundsAmount);
                for (int round = roundsAmount;;)
                {
                    mixColumnsInv();
                    invShiftRows();
                    invSubBytes();
    
                    if (--round == 0)
                    {
                        break;
                    }
    
                    xorRoundKey(round);
                }
                subRoundKey(0);
                Pack.longToLittleEndian(internalState, out, outOff);
                break;
            }
            }
        }
    return getBlockSize()
    }

    public func reset() {
    internalState.fill(0)
    }

    public func addRoundKey(round: Int64) {
    let roundKey: Array<Int64> = roundKeys[round]
    for (i in 0..wordsInBlock) {
        internalState[i] += roundKey[i]
    }
    }

    public func subRoundKey(round: Int64) {
    let roundKey: Array<Int64> = roundKeys[round]
    for (i in 0..wordsInBlock) {
        internalState[i] -= roundKey[i]
    }
    }

    public func xorRoundKey(round: Int64) {
    let roundKey: Array<Int64> = roundKeys[round]
    for (i in 0..wordsInBlock) {
        internalState[i] ^= roundKey[i]
    }
    }

    public func workingKeyExpandKT(workingKey: Array<Int64>, tempKeys: Array<Int64>) {
    let k0: Array<Int64> = Array<Int64>(wordsInBlock)
    let k1: Array<Int64> = Array<Int64>(wordsInBlock)
    internalState = new long[wordsInBlock]
    internalState[0] += wordsInBlock + wordsInKey + 1
    if (wordsInBlock == wordsInKey)        {
            Array::copyOf(workingKey,  k0.size);
            System.arraycopy(workingKey, 0, k1, 0, k1.size) {
    }
    else        {
            Array::copyOf(workingKey,  wordsInBlock);
            Array::copyOf(workingKey,  wordsInBlock);
        }
    for (wordIndex in 0..internalState.size) {
        internalState[wordIndex] += k0[wordIndex]
    }
    subBytes()
    shiftRows()
    mixColumns()
    for (wordIndex in 0..internalState.size) {
        internalState[wordIndex] ^= k1[wordIndex]
    }
    subBytes()
    shiftRows()
    mixColumns()
    for (wordIndex in 0..internalState.size) {
        internalState[wordIndex] += k0[wordIndex]
    }
    subBytes()
    shiftRows()
    mixColumns()
    Array::copyOf(internalState,  wordsInBlock)
    }

    public func workingKeyExpandEven(workingKey: Array<Int64>, tempKey: Array<Int64>) {
    let initialData: Array<Int64> = Array<Int64>(wordsInKey)
    let tempRoundKey: Array<Int64> = Array<Int64>(wordsInBlock)
    let round: Int64 = 0
    Array::copyOf(workingKey,  wordsInKey)
    let tmv: Int64 = 0x0001000100010001L
    while (true)        {
            for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
            {
                tempRoundKey[wordIndex] = tempKey[wordIndex] + tmv;
            }

            for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
            {
                internalState[wordIndex] = initialData[wordIndex] + tempRoundKey[wordIndex];
            }

            subBytes();
            shiftRows();
            mixColumns();

            for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
            {
                internalState[wordIndex] ^= tempRoundKey[wordIndex];
            }

            subBytes();
            shiftRows();
            mixColumns();

            for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
            {
                internalState[wordIndex] += tempRoundKey[wordIndex];
            }

            Array::copyOf(internalState,  wordsInBlock);

            if (roundsAmount == round)
            {
                break;
            }

            if (wordsInBlock != wordsInKey)
            {
                round += 2;
                tmv <<= 1;

                for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
                {
                    tempRoundKey[wordIndex] = tempKey[wordIndex] + tmv;
                }

                for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
                {
                    internalState[wordIndex] = initialData[wordsInBlock + wordIndex] + tempRoundKey[wordIndex];
                }

                subBytes();
                shiftRows();
                mixColumns();

                for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
                {
                    internalState[wordIndex] ^= tempRoundKey[wordIndex];
                }

                subBytes();
                shiftRows();
                mixColumns();

                for (int wordIndex = 0; wordIndex < wordsInBlock; wordIndex++)
                {
                    internalState[wordIndex] += tempRoundKey[wordIndex];
                }

                Array::copyOf(internalState,  wordsInBlock);

                if (roundsAmount == round)
                {
                    break;
                }
            }

            round += 2;
            tmv <<= 1;

            long temp = initialData[0];
            for (int i = 1; i < initialData.size; ++i) {
        initialData[i - 1] = initialData[i]
        }
            initialData[initialData.size - 1] = temp
    }
    }

    public func workingKeyExpandOdd() {
    for (roundIndex in 0..roundsAmount) {
        rotateLeft(roundKeys[roundIndex - 1], roundKeys[roundIndex])
    }
    }

    public func decryptBlock_128(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    let c0: Int64 = Pack.littleEndianToLong(in, inOff)
    let c1: Int64 = Pack.littleEndianToLong(in, inOff + 8)
    let roundKey: Array<Int64> = roundKeys[roundsAmount]
    c0 -= roundKey[0]
    c1 -= roundKey[1]
    var round = roundsAmount
    while (;)        {
            c0 = mixColumnInv(c0)) {
        let lo0: Int64 = c0, hi0 = (int)(c0 >>> 32).toInt64()
        let lo1: Int64 = c1, hi1 = (int)(c1 >>> 32).toInt64()
        {
                byte t0 = T0[lo0 & 0xFF];
                byte t1 = T1[(lo0 >>> 8) & 0xFF];
                byte t2 = T2[(lo0 >>> 16) & 0xFF];
                byte t3 = T3[lo0 >>> 24];
                lo0 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)t3 << 24);
                byte t4 = T0[hi1 & 0xFF];
                byte t5 = T1[(hi1 >>> 8) & 0xFF];
                byte t6 = T2[(hi1 >>> 16) & 0xFF];
                byte t7 = T3[hi1 >>> 24];
                hi1 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)t7 << 24);
                c0 = (lo0 & 0xFFFFFFFFL) | ((long)hi1 << 32);
            }
        {
                byte t0 = T0[lo1 & 0xFF];
                byte t1 = T1[(lo1 >>> 8) & 0xFF];
                byte t2 = T2[(lo1 >>> 16) & 0xFF];
                byte t3 = T3[lo1 >>> 24];
                lo1 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)t3 << 24);
                byte t4 = T0[hi0 & 0xFF];
                byte t5 = T1[(hi0 >>> 8) & 0xFF];
                byte t6 = T2[(hi0 >>> 16) & 0xFF];
                byte t7 = T3[hi0 >>> 24];
                hi0 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)t7 << 24);
                c1 = (lo1 & 0xFFFFFFFFL) | ((long)hi0 << 32);
            }
        if (--round == 0) {
            break
        }
        roundKey = roundKeys[round]
        c0 ^= roundKey[0]
        c1 ^= roundKey[1]
        c1 = mixColumnInv(c1
    }
    roundKey = roundKeys[0]
    c0 -= roundKey[0]
    c1 -= roundKey[1]
    Pack.longToLittleEndian(c0, out, outOff)
    Pack.longToLittleEndian(c1, out, outOff + 8)
    }

    public func encryptBlock_128(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64) {
    let c0: Int64 = Pack.littleEndianToLong(in, inOff)
    let c1: Int64 = Pack.littleEndianToLong(in, inOff + 8)
    let roundKey: Array<Int64> = roundKeys[0]
    c0 += roundKey[0]
    c1 += roundKey[1]
    var round = 0
    while (;)        {
            int lo0 = (int)c0, hi0 = (int)(c0 >>> 32)) {
        c1, hi1 = (int)(c1 >>> 32)
        {
                byte t0 = S0[lo0 & 0xFF];
                byte t1 = S1[(lo0 >>> 8) & 0xFF];
                byte t2 = S2[(lo0 >>> 16) & 0xFF];
                byte t3 = S3[lo0 >>> 24];
                lo0 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)t3 << 24);
                byte t4 = S0[hi1 & 0xFF];
                byte t5 = S1[(hi1 >>> 8) & 0xFF];
                byte t6 = S2[(hi1 >>> 16) & 0xFF];
                byte t7 = S3[hi1 >>> 24];
                hi1 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)t7 << 24);
                c0 = (lo0 & 0xFFFFFFFFL) | ((long)hi1 << 32);
            }
        {
                byte t0 = S0[lo1 & 0xFF];
                byte t1 = S1[(lo1 >>> 8) & 0xFF];
                byte t2 = S2[(lo1 >>> 16) & 0xFF];
                byte t3 = S3[lo1 >>> 24];
                lo1 = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)t3 << 24);
                byte t4 = S0[hi0 & 0xFF];
                byte t5 = S1[(hi0 >>> 8) & 0xFF];
                byte t6 = S2[(hi0 >>> 16) & 0xFF];
                byte t7 = S3[hi0 >>> 24];
                hi0 = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)t7 << 24);
                c1 = (lo1 & 0xFFFFFFFFL) | ((long)hi0 << 32);
            }
        c0 = mixColumn(c0)
        c1 = mixColumn(c1)
        if (++round == roundsAmount) {
            break
        }
        roundKey = roundKeys[round]
        c0 ^= roundKey[0]
        c1 ^= roundKey[1]
        int lo1 = (int
    }
    roundKey = roundKeys[roundsAmount]
    c0 += roundKey[0]
    c1 += roundKey[1]
    Pack.longToLittleEndian(c0, out, outOff)
    Pack.longToLittleEndian(c1, out, outOff + 8)
    }

    public func subBytes() {
    for (i in 0..wordsInBlock) {
        let u: Int64 = internalState[i]
        let lo: Int64 = u, hi = (int)(u >>> 32).toInt64()
        let t0: Int8 = S0[lo & 0xFF]
        let t1: Int8 = S1[(lo >>> 8) & 0xFF]
        let t2: Int8 = S2[(lo >>> 16) & 0xFF]
        let t3: Int8 = S3[lo >>> 24]
        lo = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)t3 << 24)
        let t4: Int8 = S0[hi & 0xFF]
        let t5: Int8 = S1[(hi >>> 8) & 0xFF]
        let t6: Int8 = S2[(hi >>> 16) & 0xFF]
        let t7: Int8 = S3[hi >>> 24]
        hi = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)t7 << 24)
        internalState[i] = (lo & 0xFFFFFFFFL) | ((long)hi << 32)
    }
    }

    public func invSubBytes() {
    for (i in 0..wordsInBlock) {
        let u: Int64 = internalState[i]
        let lo: Int64 = u, hi = (int)(u >>> 32).toInt64()
        let t0: Int8 = T0[lo & 0xFF]
        let t1: Int8 = T1[(lo >>> 8) & 0xFF]
        let t2: Int8 = T2[(lo >>> 16) & 0xFF]
        let t3: Int8 = T3[lo >>> 24]
        lo = (t0 & 0xFF) | ((t1 & 0xFF) << 8) | ((t2 & 0xFF) << 16) | ((int)t3 << 24)
        let t4: Int8 = T0[hi & 0xFF]
        let t5: Int8 = T1[(hi >>> 8) & 0xFF]
        let t6: Int8 = T2[(hi >>> 16) & 0xFF]
        let t7: Int8 = T3[hi >>> 24]
        hi = (t4 & 0xFF) | ((t5 & 0xFF) << 8) | ((t6 & 0xFF) << 16) | ((int)t7 << 24)
        internalState[i] = (lo & 0xFFFFFFFFL) | ((long)hi << 32)
    }
    }

    public func shiftRows() {
    match (wordsInBlock)        {
        case 2:
        {
            long c0 = internalState[0], c1 = internalState[1];
            long d;

            d = (c0 ^ c1) & 0xFFFFFFFF00000000L; c0 ^= d; c1 ^= d;

            internalState[0] = c0;
            internalState[1] = c1;
            break;
        }
        case 4:
        {
            long c0 = internalState[0], c1 = internalState[1], c2 = internalState[2], c3 = internalState[3];
            long d;

            d = (c0 ^ c2) & 0xFFFFFFFF00000000L; c0 ^= d; c2 ^= d;
            d = (c1 ^ c3) & 0x0000FFFFFFFF0000L; c1 ^= d; c3 ^= d;

            d = (c0 ^ c1) & 0xFFFF0000FFFF0000L; c0 ^= d; c1 ^= d;
            d = (c2 ^ c3) & 0xFFFF0000FFFF0000L; c2 ^= d; c3 ^= d;

            internalState[0] = c0;
            internalState[1] = c1;
            internalState[2] = c2;
            internalState[3] = c3;
            break;
        }
        case 8:
        {
            long c0 = internalState[0], c1 = internalState[1], c2 = internalState[2], c3 = internalState[3];
            long c4 = internalState[4], c5 = internalState[5], c6 = internalState[6], c7 = internalState[7];
            long d;

            d = (c0 ^ c4) & 0xFFFFFFFF00000000L; c0 ^= d; c4 ^= d;
            d = (c1 ^ c5) & 0x00FFFFFFFF000000L; c1 ^= d; c5 ^= d;
            d = (c2 ^ c6) & 0x0000FFFFFFFF0000L; c2 ^= d; c6 ^= d;
            d = (c3 ^ c7) & 0x000000FFFFFFFF00L; c3 ^= d; c7 ^= d;

            d = (c0 ^ c2) & 0xFFFF0000FFFF0000L; c0 ^= d; c2 ^= d;
            d = (c1 ^ c3) & 0x00FFFF0000FFFF00L; c1 ^= d; c3 ^= d;
            d = (c4 ^ c6) & 0xFFFF0000FFFF0000L; c4 ^= d; c6 ^= d;
            d = (c5 ^ c7) & 0x00FFFF0000FFFF00L; c5 ^= d; c7 ^= d;

            d = (c0 ^ c1) & 0xFF00FF00FF00FF00L; c0 ^= d; c1 ^= d;
            d = (c2 ^ c3) & 0xFF00FF00FF00FF00L; c2 ^= d; c3 ^= d;
            d = (c4 ^ c5) & 0xFF00FF00FF00FF00L; c4 ^= d; c5 ^= d;
            d = (c6 ^ c7) & 0xFF00FF00FF00FF00L; c6 ^= d; c7 ^= d;

            internalState[0] = c0;
            internalState[1] = c1;
            internalState[2] = c2;
            internalState[3] = c3;
            internalState[4] = c4;
            internalState[5] = c5;
            internalState[6] = c6;
            internalState[7] = c7;
            break;
        }
        default:
        {
            throw new IllegalStateException("unsupported block length: only 128/256/512 are allowed") {
    }
    }

    public func invShiftRows() {
    match (wordsInBlock)        {
        case 2:
        {
            long c0 = internalState[0], c1 = internalState[1];
            long d;

            d = (c0 ^ c1) & 0xFFFFFFFF00000000L; c0 ^= d; c1 ^= d;

            internalState[0] = c0;
            internalState[1] = c1;
            break;
        }
        case 4:
        {
            long c0 = internalState[0], c1 = internalState[1], c2 = internalState[2], c3 = internalState[3];
            long d;

            d = (c0 ^ c1) & 0xFFFF0000FFFF0000L; c0 ^= d; c1 ^= d;
            d = (c2 ^ c3) & 0xFFFF0000FFFF0000L; c2 ^= d; c3 ^= d;

            d = (c0 ^ c2) & 0xFFFFFFFF00000000L; c0 ^= d; c2 ^= d;
            d = (c1 ^ c3) & 0x0000FFFFFFFF0000L; c1 ^= d; c3 ^= d;

            internalState[0] = c0;
            internalState[1] = c1;
            internalState[2] = c2;
            internalState[3] = c3;
            break;
        }
        case 8:
        {
            long c0 = internalState[0], c1 = internalState[1], c2 = internalState[2], c3 = internalState[3];
            long c4 = internalState[4], c5 = internalState[5], c6 = internalState[6], c7 = internalState[7];
            long d;

            d = (c0 ^ c1) & 0xFF00FF00FF00FF00L; c0 ^= d; c1 ^= d;
            d = (c2 ^ c3) & 0xFF00FF00FF00FF00L; c2 ^= d; c3 ^= d;
            d = (c4 ^ c5) & 0xFF00FF00FF00FF00L; c4 ^= d; c5 ^= d;
            d = (c6 ^ c7) & 0xFF00FF00FF00FF00L; c6 ^= d; c7 ^= d;

            d = (c0 ^ c2) & 0xFFFF0000FFFF0000L; c0 ^= d; c2 ^= d;
            d = (c1 ^ c3) & 0x00FFFF0000FFFF00L; c1 ^= d; c3 ^= d;
            d = (c4 ^ c6) & 0xFFFF0000FFFF0000L; c4 ^= d; c6 ^= d;
            d = (c5 ^ c7) & 0x00FFFF0000FFFF00L; c5 ^= d; c7 ^= d;

            d = (c0 ^ c4) & 0xFFFFFFFF00000000L; c0 ^= d; c4 ^= d;
            d = (c1 ^ c5) & 0x00FFFFFFFF000000L; c1 ^= d; c5 ^= d;
            d = (c2 ^ c6) & 0x0000FFFFFFFF0000L; c2 ^= d; c6 ^= d;
            d = (c3 ^ c7) & 0x000000FFFFFFFF00L; c3 ^= d; c7 ^= d;

            internalState[0] = c0;
            internalState[1] = c1;
            internalState[2] = c2;
            internalState[3] = c3;
            internalState[4] = c4;
            internalState[5] = c5;
            internalState[6] = c6;
            internalState[7] = c7;
            break;
        }
        default:
        {
            throw new IllegalStateException("unsupported block length: only 128/256/512 are allowed") {
    }
    }

    static public func mixColumn(c: Int64): Int64 {
    //        // Calculate column multiplied by powers of 'x'
    //        long x0 = c;
    //        long x1 = mulX(x0);
    //        long x2 = mulX(x1);
    //        long x3 = mulX(x2);
    //
    //        // Calculate products with circulant matrix from (0x01, 0x01, 0x05, 0x01, 0x08, 0x06, 0x07, 0x04)
    //        long m0 = x0;
    //        long m1 = x0;
    //        long m2 = x0 ^ x2;
    //        long m3 = x0;
    //        long m4 = x3;
    //        long m5 = x1 ^ x2;
    //        long m6 = x0 ^ x1 ^ x2;
    //        long m7 = x2;
    //
    //        // Assemble the rotated products
    //        return m0
    //            ^ rotate(8, m1)
    //            ^ rotate(16, m2)
    //            ^ rotate(24, m3)
    //            ^ rotate(32, m4)
    //            ^ rotate(40, m5)
    //            ^ rotate(48, m6)
    //            ^ rotate(56, m7);
    let x1: Int64 = mulX(c)
    long u, v
    u  = rotate(8, c) ^ c
    u ^= rotate(16, u)
    u ^= rotate(48, c)
    v  = mulX2(u ^ c ^ x1)
    return u ^ rotate(32, v) ^ rotate(40, x1) ^ rotate(48, x1)
    }

    public func mixColumns() {
    for (col in 0..wordsInBlock) {
        internalState[col] = mixColumn(internalState[col])
    }
    }

    static public func mixColumnInv(c: Int64): Int64 {
    // // Calculate column multiplied by powers of 'x'
        long x0 = c;
        long x1 = mulX(x0);
        long x2 = mulX(x1);
        long x3 = mulX(x2);
        long x4 = mulX(x3);
        long x5 = mulX(x4);
        long x6 = mulX(x5);
        long x7 = mulX(x6);

        // Calculate products with circulant matrix from (0xAD,0x95,0x76,0xA8,0x2F,0x49,0xD7,0xCA)
//        long m0 = x0 ^ x2 ^ x3 ^ x5 ^ x7;
//        long m1 = x0 ^ x2 ^ x4 ^ x7;
//        long m2 = x1 ^ x2 ^ x4 ^ x5 ^ x6;
//        long m3 = x3 ^ x5 ^ x7;
//        long m4 = x0 ^ x1 ^ x2 ^ x3 ^ x5;
//        long m5 = x0 ^ x3 ^ x6;
//        long m6 = x0 ^ x1 ^ x2 ^ x4 ^ x6 ^ x7;
//        long m7 = x1 ^ x3 ^ x6 ^ x7;

        long m5 = x0 ^ x3 ^ x6;
        x0 ^= x2;
        long m3 = x3 ^ x5 ^ x7;
        long m0 = m3 ^ x0;
        long m6 = x0 ^ x4;
        long m1 = m6 ^ x7;
        x5 ^= x1;
        x7 ^= x1 ^ x6;
        long m2 = x2 ^ x4 ^ x5 ^ x6;
        long m4 = x0 ^ x3 ^ x5;
        m6 ^= x7;
        long m7 = x3 ^ x7;

        // Assemble the rotated products
        return m0
            ^ rotate(8, m1)
            ^ rotate(16, m2)
            ^ rotate(24, m3)
            ^ rotate(32, m4)
            ^ rotate(40, m5)
            ^ rotate(48, m6)
            ^ rotate(56, m7);
    /                long u0 = c
    u0 ^= rotate( 8, u0)
    u0 ^= rotate(32, u0)
    u0 ^= rotate(48, c)
    let t: Int64 = u0 ^ c
    let c48: Int64 = rotate(48, c)
    let c56: Int64 = rotate(56, c)
    let u7: Int64 = t ^ c56
    let u6: Int64 = rotate(56, t)
    u6 ^= mulX(u7)
    let u5: Int64 = rotate(16, t) ^ c
    u5 ^= rotate(40, mulX(u6) ^ c)
    let u4: Int64 = t ^ c48
    u4 ^= mulX(u5)
    let u3: Int64 = rotate(16, u0)
    u3 ^= mulX(u4)
    let u2: Int64 = t ^ rotate(24, c) ^ c48 ^ c56
    u2 ^= mulX(u3)
    let u1: Int64 = rotate(32, t) ^ c ^ c56
    u1 ^= mulX(u2)
    u0 ^= mulX(rotate(40, u1))
    return u0
    }

    public func mixColumnsInv() {
    for (col in 0..wordsInBlock) {
        internalState[col] = mixColumnInv(internalState[col])
    }
    }

    static public func mulX(n: Int64): Int64 {
    return ((n & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((n & 0x8080808080808080L) >>> 7) * 0x1DL)
    }

    static public func mulX2(n: Int64): Int64 {
    return ((n & 0x3F3F3F3F3F3F3F3FL) << 2) ^ (((n & 0x8080808080808080L) >>> 6) * 0x1DL) ^ (((n & 0x4040404040404040L) >>> 6) * 0x1DL)
    }

    static public func mulX4(n: Int64): Int64 {
    //        long u = n & 0xF0F0F0F0F0F0F0F0L;
    //        return ((n & 0x0F0F0F0F0F0F0F0FL) << 4) ^ u ^ (u >>> 1) ^ (u >>> 2) ^ (u >>> 4);
    //
    }

    static public func multiplyGFx8(u: Int64, v: Int64, vMaxDegree: Int64): Int64 {
    //        long r = u & ((v & 0x0101010101010101L) * 0xFFL);
    //        for (int i = 1; i <= vMaxDegree; ++i)
    //        {
    //            u = ((u & 0x7F7F7F7F7F7F7F7FL) << 1) ^ (((u >>> 7) & 0x0101010101010101L) * 0x1DL);
    //            v >>>= 1;
    //
    //            r ^= u & ((v & 0x0101010101010101L) * 0xFFL);
    //        }
    //
    //        return r;
    //
    }

    static public func multiplyMDS(u: Int64): Int64 {
    //        long r = 0, s = 0, t = (u >>> 8);
    //        r ^= u & 0x0000001F00000000L; r <<= 1;
    //        s ^= t & 0x00000000E0000000L; s <<= 1;
    //        r ^= u & 0x3F3F3F00003F0000L; r <<= 1;
    //        s ^= t & 0x00C0C0C00000C000L; s <<= 1;
    //        r ^= u & 0x007F7F0000000000L; r <<= 1;
    //        s ^= t & 0x0000808000000000L; s <<= 1;
    //        r ^= u & 0x00FF0000FFFFFFFFL;
    //        r ^= s ^ (s << 2) ^ (s << 3) ^ (s << 4);
    //        return r;
    //
    }

    static public func rotate(n: Int64, x: Int64): Int64 {
    return (x >>> n) | (x << -n)
    }

    public func rotateLeft(x: Array<Int64>, z: Array<Int64>) {
    match (wordsInBlock)        {
        case 2:
        {
            long x0 = x[0], x1 = x[1];
            z[0] = (x0 >>> 56) | (x1 << 8);
            z[1] = (x1 >>> 56) | (x0 << 8);
            break;
        }
        case 4:
        {
            long x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3];
            z[0] = (x1 >>> 24) | (x2 << 40);
            z[1] = (x2 >>> 24) | (x3 << 40);
            z[2] = (x3 >>> 24) | (x0 << 40);
            z[3] = (x0 >>> 24) | (x1 << 40);
            break;
        }
        case 8:
        {
            long x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3];
            long x4 = x[4], x5 = x[5], x6 = x[6], x7 = x[7];
            z[0] = (x2 >>> 24) | (x3 << 40);
            z[1] = (x3 >>> 24) | (x4 << 40);
            z[2] = (x4 >>> 24) | (x5 << 40);
            z[3] = (x5 >>> 24) | (x6 << 40);
            z[4] = (x6 >>> 24) | (x7 << 40);
            z[5] = (x7 >>> 24) | (x0 << 40);
            z[6] = (x0 >>> 24) | (x1 << 40);
            z[7] = (x1 >>> 24) | (x2 << 40);
            break;
        }
        default:
        {
            throw new IllegalStateException("unsupported block length: only 128/256/512 are allowed") {
    }
    }

}