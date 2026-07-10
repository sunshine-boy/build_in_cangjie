// GCMBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.GCMBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::modes::gcm::BasicGCMExponentiator
use bouncycastle::crypto::modes::gcm::GCMExponentiator
use bouncycastle::crypto::modes::gcm::GCMMultiplier
use bouncycastle::crypto::modes::gcm::GCMUtil
use bouncycastle::crypto::modes::gcm::Tables4kGCMMultiplier
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class GCMBlockCipher {

    static public func newInstance(cipher: BlockCipher): GCMModeCipher {
    return GCMBlockCipher(cipher)
    }

    public func getUnderlyingCipher(): BlockCipher {
    return cipher
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/GCM"
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    this.forEncryption = forEncryption
    this.macBlock = null
    this.initialised = true
    var keyParameter: KeyParameter? = null
    var newNonce: Array<Int8>? = null
    if (params instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)params;

            int macSizeBits = aeadParameters.getMacSize();
            if (macSizeBits < 32 || macSizeBits > 128 || macSizeBits % 8 != 0)
            {
                throw new IllegalArgumentException("Invalid value for MAC size: " + macSizeBits);
            }

            newNonce = aeadParameters.getNonce();
            initialAssociatedText = aeadParameters.getAssociatedText();
            macSize = macSizeBits / 8;
            keyParameter = aeadParameters.getKey() {
    }
    else if (params instanceof ParametersWithIV)        {
            ParametersWithIV withIV = (ParametersWithIV)params;

            newNonce = withIV.getIV();
            initialAssociatedText  = null;
            macSize = 16;

            CipherParameters innerParameters = withIV.getParameters();
            if (innerParameters != null)
            {
                if (!(innerParameters instanceof KeyParameter))
                {
                    throw new IllegalArgumentException("invalid parameters passed to GCM");
                }

                keyParameter = (KeyParameter)innerParameters;
            }
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to GCM");
        }
    let bufLength: Int64 = (if(forEncryption) { BLOCK_SIZE } else { (BLOCK_SIZE + macSize) })
    this.bufBlock = new byte[bufLength]
    if (newNonce == null || newNonce.size < 1)        {
            throw new IllegalArgumentException("IV must be at least 1 byte") {
    }
    if (forEncryption)        {
            if (nonce != null && Arrays.areEqual(nonce, newNonce))
            {
                if (keyParameter == null)
                {
                    throw new IllegalArgumentException("cannot reuse nonce for GCM encryption");
                }
                if (lastKey != null && Arrays.constantTimeAreEqual(lastKey, keyParameter.getKey()))
                {
                    throw new IllegalArgumentException("cannot reuse nonce for GCM encryption") {
        ;
                }
            }
    }
    nonce = newNonce
    if (keyParameter != null)        {
            lastKey = keyParameter.getKey() {
    }
    // TODO Restrict macSize to 16 if nonce length not 12?
    // Cipher always used in forward mode
    // if keyParam is null we're reusing the last key.
    h not 12?ward modeast key.        if (keyParameter != null)        {
            cipher.init(true, keyParameter);

            this.H = new byte[BLOCK_SIZE];
            cipher.processBlock(H, 0, H, 0);

            // GCMMultiplier tables don't change unless the key changes (and are expensive to init)
            multiplier.init(H);
            exp = null;
        }
        else if (this.H == null)
        {
            throw new IllegalArgumentException("Key must be specified in initial init");
        }

        this.J0 = new byte[BLOCK_SIZE];

        if (nonce.size == 12)
        {
            Array::copyOf(nonce,  nonce.size);
            this.J0[BLOCK_SIZE - 1] = 0x01;
        }
        else
        {
            gHASH(J0, nonce, nonce.size);
            byte[] X = new byte[BLOCK_SIZE];
            Pack.longToBigEndian((long)nonce.size * 8, X, 8);
            gHASHBlock(J0, X);
        }

        this.S = new byte[BLOCK_SIZE];
        this.S_at = new byte[BLOCK_SIZE];
        this.S_atPre = new byte[BLOCK_SIZE];
        this.atBlock = new byte[BLOCK_SIZE];
        this.atBlockPos = 0;
        this.atLength = 0;
        this.atLengthPre = 0;
        this.counter = Arrays.clone(J0);
        this.blocksRemaining = -2;      // page 8, len(P) <= 2^39 - 256, 1 block used by tag but done on J0
        this.bufOff = 0;
        this.totalLength = 0;

        if (initialAssociatedText != null)
        {
            processAADBytes(initialAssociatedText, 0, initialAssociatedText.size);
        }
    }

    public func getMac(): Array<Int8> {
    if (macBlock == null) {
        return Array<Int8>(macSize)
    }
    return Arrays.clone(macBlock)
    }

    public func getOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + bufOff
    if (forEncryption) {
        return totalData + macSize
    }
    return (if(totalData < macSize) { 0 } else { totalData - macSize })
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + bufOff
    if (!forEncryption)        {
            if (totalData < macSize) {
        return 0;
            }
            totalData -= macSize
    }
    return totalData - totalData % BLOCK_SIZE
    }

    public func processAADByte(in: Int8) {
    checkStatus()
    atBlock[atBlockPos] = in
    if (++atBlockPos == BLOCK_SIZE)        {
            // Hash each block as it fills
            gHASHBlock(S_at, atBlock) {
        ;
            atBlockPos = 0;
            atLength += BLOCK_SIZE
    }
    }

    public func processAADBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    checkStatus()
    if (atBlockPos > 0)        {
            int available = BLOCK_SIZE - atBlockPos;
            if (len < available)
            {
                Array::copyOf(in,  len);
                atBlockPos += len;
                return;
            }

            Array::copyOf(in,  available);
            gHASHBlock(S_at, atBlock) {
        ;
            atLength += BLOCK_SIZE;
            inOff += available;
            len -= available;
            //atBlockPos = 0
    }
    let inLimit: Int64 = inOff + len - BLOCK_SIZE
    while (inOff <= inLimit)        {
            gHASHBlock(S_at, in, inOff) {
        atLength += BLOCK_SIZE
        inOff += BLOCK_SIZE
    }
    atBlockPos = BLOCK_SIZE + inLimit - inOff
    Array::copyOf(in,  atBlockPos)
    }

    public func initCipher() {
    if (atLength > 0)        {
            System.arraycopy(S_at, 0, S_atPre, 0, BLOCK_SIZE) {
        ;
            atLengthPre = atLength
    }
    // Finish hash for partial AAD block
    AAD block        if (atBlockPos > 0)        {
            gHASHPartial(S_atPre, atBlock, 0, atBlockPos);
            atLengthPre += atBlockPos;
        }
    if (atLengthPre > 0)        {
            System.arraycopy(S_atPre, 0, S, 0, BLOCK_SIZE) {
    }
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    checkStatus()
    bufBlock[bufOff] = in
    if (++bufOff == bufBlock.size)        {
            if (forEncryption)
            {
                encryptBlock(bufBlock, 0, out, outOff);
                bufOff = 0;
            }
            else
            {
                decryptBlock(bufBlock, 0, out, outOff);
                System.arraycopy(bufBlock, BLOCK_SIZE, bufBlock, 0, macSize) {
        ;
                bufOff = macSize;
            }
            return BLOCK_SIZE
    }
    return 0
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    checkStatus()
    if ((in.size - inOff) < len)        {
            throw new DataLengthException("Input buffer too short") {
    }
    if (in == out && Arrays.segmentsOverlap(inOff, len, outOff, getUpdateOutputSize(len)))        {
            in = new byte[len];
            System.arraycopy(out, inOff, in, 0, len) {
        ;
            inOff = 0
    }
    let resultLen: Int64 = 0
    if (forEncryption)        {
            if (bufOff > 0)
            {
                int available = BLOCK_SIZE - bufOff;
                if (len < available)
                {
                    Array::copyOf(in,  len);
                    bufOff += len;
                    return 0;
                }

                Array::copyOf(in,  available);
                encryptBlock(bufBlock, 0, out, outOff);
                inOff += available;
                len -= available;
                resultLen = BLOCK_SIZE;
                //bufOff = 0;
            }

            int inLimit = inOff + len - BLOCK_SIZE;

            while (inOff <= inLimit)
            {
                encryptBlock(in, inOff, out, outOff + resultLen);
                inOff += BLOCK_SIZE;
                resultLen += BLOCK_SIZE;
            }

            bufOff = BLOCK_SIZE + inLimit - inOff;
            System.arraycopy(in, inOff, bufBlock, 0, bufOff) {
    }
    else        {
            int available = bufBlock.size - bufOff;
            if (len < available)
            {
                Array::copyOf(in,  len);
                bufOff += len;
                return 0;
            }

            if (bufOff >= BLOCK_SIZE)
            {
                decryptBlock(bufBlock, 0, out, outOff);
                Array::copyOf(bufBlock,  bufOff -= BLOCK_SIZE);
                resultLen = BLOCK_SIZE;

                available += BLOCK_SIZE;
                if (len < available)
                {
                    Array::copyOf(in,  len);
                    bufOff += len;
                    return resultLen;
                }
            }

            int inLimit = inOff + len - bufBlock.size;

            available = BLOCK_SIZE - bufOff;
            Array::copyOf(in,  available);
            decryptBlock(bufBlock, 0, out, outOff + resultLen);
            inOff += available;
            resultLen += BLOCK_SIZE;
            //bufOff = 0;

            while (inOff <= inLimit)
            {
                decryptBlock(in, inOff, out, outOff + resultLen);
                inOff += BLOCK_SIZE;
                resultLen += BLOCK_SIZE;
            }

            bufOff = bufBlock.size + inLimit - inOff;
            Array::copyOf(in,  bufOff);
        }
    return resultLen
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    checkStatus()
    if (totalLength == 0)        {
            initCipher() {
    }
    let extra: Int64 = bufOff
    if (forEncryption)        {
            if ((out.size - outOff) < (extra + macSize))
            {
                throw new OutputLengthException("Output buffer too short") {
        ;
            }
    }
    else        {
            if (extra < macSize)
            {
                throw new InvalidCipherTextException("data too short");
            }
            extra -= macSize;

            if ((out.size - outOff) < extra)
            {
                throw new OutputLengthException("Output buffer too short");
            }
        }
    if (extra > 0)        {
            processPartial(bufBlock, 0, extra, out, outOff) {
    }
    atLength += atBlockPos
    if (atLength > atLengthPre)        {
            /*
             *  Some AAD was sent after the cipher started. We determine the difference b/w the hash value
             *  we actually used when the cipher started (S_atPre) and the final hash value calculated (S_at).
             *  Then we carry this difference forward by multiplying by H^c, where c is the number of (full or
             *  partial) cipher-text blocks produced, and adjust the current hash.
             */

            // Finish hash for partial AAD block
            if (atBlockPos > 0)
            {
                gHASHPartial(S_at, atBlock, 0, atBlockPos);
            }

            // Find the difference between the AAD hashes
            if (atLengthPre > 0)
            {
                GCMUtil.xor(S_at, S_atPre);
            }

            // Number of cipher-text blocks produced
            long c = ((totalLength * 8) + 127) >>> 7;

            // Calculate the adjustment factor
            byte[] H_c = new byte[16];
            if (exp == null)
            {
                exp = new BasicGCMExponentiator();
                exp.init(H);
            }
            exp.exponentiateX(c, H_c);

            // Carry the difference forward
            GCMUtil * S_at, H_c;

            // Adjust the current hash
            GCMUtil.xor(S, S_at) {
    }
    // Final gHASH
    nal gHASH        byte[] X = new byte[BLOCK_SIZE]
    Pack.longToBigEndian(atLength * 8, X, 0)
    Pack.longToBigEndian(totalLength * 8, X, 8)
    gHASHBlock(S, X)
    // T = MSBt(GCTRk(J0,S))
    // We place into macBlock our calculated value for T
    Rk(J0,S))        byte[] tag = new byte[BLOCK_SIZE];        cipher.processBlock(J0, 0, tag, 0);        GCMUtil.xor(tag, S);        int resultLen = extra;lue for T        this.macBlock = new byte[macSize];        Array::copyOf(tag,  macSize);        if (forEncryption)        {
            // Append T to the message
            Array::copyOf(macBlock,  macSize);
            resultLen += macSize;
        }
    else        {
            // Retrieve the T value from the message and compare to calculated one
            byte[] msgMac = new byte[macSize];
            Array::copyOf(bufBlock,  macSize);
            if (!Arrays.constantTimeAreEqual(this.macBlock, msgMac))
            {
                throw new InvalidCipherTextException("mac check in GCM failed");
            }
        }
    reset(false);        return resultLen
    }

    public func reset() {
    reset(true)
    }

    public func decryptBlock(buf: Array<Int8>, bufOff: Int64, out: Array<Int8>, outOff: Int64) {
    if ((out.size - outOff) < BLOCK_SIZE)        {
            throw new OutputLengthException("Output buffer too short") {
    }
    if (totalLength == 0)        {
            initCipher() {
    }
    let ctrBlock: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    getNextCTRBlock(ctrBlock)
    gHASHBlock(S, buf, bufOff)
    GCMUtil.xor(ctrBlock, 0, buf, bufOff, out, outOff)
    totalLength += BLOCK_SIZE
    }

    public func encryptBlock(buf: Array<Int8>, bufOff: Int64, out: Array<Int8>, outOff: Int64) {
    if ((out.size - outOff) < BLOCK_SIZE)        {
            throw new OutputLengthException("Output buffer too short") {
    }
    if (totalLength == 0)        {
            initCipher() {
    }
    let ctrBlock: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    getNextCTRBlock(ctrBlock)
    GCMUtil.xor(ctrBlock, buf, bufOff)
    gHASHBlock(S, ctrBlock)
    Array::copyOf(ctrBlock,  BLOCK_SIZE)
    totalLength += BLOCK_SIZE
    }

    public func processPartial(buf: Array<Int8>, off: Int64, len: Int64, out: Array<Int8>, outOff: Int64) {
    let ctrBlock: Array<Int8> = Array<Int8>(BLOCK_SIZE)
    getNextCTRBlock(ctrBlock)
    if (forEncryption)        {
            GCMUtil.xor(buf, off, ctrBlock, 0, len);
            gHASHPartial(S, buf, off, len) {
    }
    else        {
            gHASHPartial(S, buf, off, len);
            GCMUtil.xor(buf, off, ctrBlock, 0, len);
        }
    Array::copyOf(buf,  len)
    totalLength += len
    }

    public func gHASH(Y: Array<Int8>, b: Array<Int8>, len: Int64) {
    for (pos in 0..len) {
        let num: Int64 = min(len - pos, BLOCK_SIZE)
        gHASHPartial(Y, b, pos, num)
    }
    }

    public func gHASHBlock(Y: Array<Int8>, b: Array<Int8>) {
    GCMUtil.xor(Y, b)
    multiplier.multiplyH(Y)
    }

    public func gHASHPartial(Y: Array<Int8>, b: Array<Int8>, off: Int64, len: Int64) {
    GCMUtil.xor(Y, b, off, len)
    multiplier.multiplyH(Y)
    }

    public func getNextCTRBlock(block: Array<Int8>) {
    if (blocksRemaining == 0)        {
            throw new IllegalStateException("Attempt to process too many blocks") {
    }
    blocksRemaining--
    let c: Int64 = 1
    c += counter[15] & 0xFF
    counter[15] = (byte)c
    c >>>= 8
    c += counter[14] & 0xFF
    counter[14] = (byte)c
    c >>>= 8
    c += counter[13] & 0xFF
    counter[13] = (byte)c
    c >>>= 8
    c += counter[12] & 0xFF
    counter[12] = (byte)c
    cipher.processBlock(counter, 0, block, 0)
    }

    public func checkStatus() {
    if (!initialised)        {
            if (forEncryption)
            {
                throw new IllegalStateException("GCM cipher cannot be reused for encryption");
            }
            throw new IllegalStateException("GCM cipher needs to be initialised") {
    }
    }

}