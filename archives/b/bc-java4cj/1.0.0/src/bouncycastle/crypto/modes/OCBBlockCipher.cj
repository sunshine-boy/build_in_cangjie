// OCBBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.OCBBlockCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Longs
use std::collection

class OCBBlockCipher {

    public func getUnderlyingCipher(): BlockCipher {
    return mainCipher
    }

    public func getAlgorithmName(): String {
    return mainCipher.getAlgorithmName() + "/OCB"
    }

    public func init(forEncryption: Bool, parameters: CipherParameters) {
    let oldForEncryption: Bool = this.forEncryption
    this.forEncryption = forEncryption
    this.macBlock = null
    var keyParameter: KeyParameter
    var N: Array<Int8>
    if (parameters instanceof AEADParameters)        {
            AEADParameters aeadParameters = (AEADParameters)parameters;

            N = aeadParameters.getNonce();
            initialAssociatedText = aeadParameters.getAssociatedText();

            int macSizeBits = aeadParameters.getMacSize();
            if (macSizeBits < 64 || macSizeBits > 128 || macSizeBits % 8 != 0)
            {
                throw new IllegalArgumentException("Invalid value for MAC size: " + macSizeBits);
            }

            macSize = macSizeBits / 8;
            keyParameter = aeadParameters.getKey() {
    }
    else if (parameters instanceof ParametersWithIV)        {
            ParametersWithIV parametersWithIV = (ParametersWithIV)parameters;

            N = parametersWithIV.getIV();
            initialAssociatedText = null;
            macSize = 16;
            keyParameter = (KeyParameter)parametersWithIV.getParameters();
        }
    else        {
            throw new IllegalArgumentException("invalid parameters passed to OCB");
        }
    this.hashBlock = new byte[16]
    (if(this.mainBlock = new byte[forEncryption) { BLOCK_SIZE } else { (BLOCK_SIZE + macSize)] })
    if (N == null) {
        N = new byte[0]
    }
    if (N.size > 15)        {
            throw new IllegalArgumentException("IV must be no more than 15 bytes") {
    }
    // RFC 7253 sec. 5.1 ("It is crucial that, as one encrypts, one does not repeat a nonce"),
    nonce"),
        // and the general AEAD rule of RFC 5116 sec. 2.1, require a distinct nonce per encryption
        // under a given key; reuse collapses OCB's security (offset and keystream reuse, and per
        // RFC 7253 makes forgery trivial). That obligation is the caller's, so this guard enforces
        // it defensively, mirroring GCMBlockCipher. A null key parameter (explicit key re-use) with
        // a repeated nonce is also caught. A fresh nonce or key, reset(), or init for decryption are
        // all unaffected.
        if (forEncryption && lastN != null && Arrays.areEqual(lastN, N))
        {
            if (keyParameter == null)
            {
                throw new IllegalArgumentException("cannot reuse nonce for OCB encryption");
            }
            if (Arrays.areEqual(lastKey, keyParameter.getKey()))
            {
                throw new IllegalArgumentException("cannot reuse nonce for OCB encryption");
            }
        }

        lastN = N;
        if (keyParameter != null)
        {
            lastKey = keyParameter.getKey();
        }

        /*
         * KEY-DEPENDENT INITIALISATION
         */

        if (keyParameter != null)
        {
            // hashCipher always used in forward mode
            hashCipher.init(true, keyParameter);
            mainCipher.init(forEncryption, keyParameter);
            KtopInput = null;
        }
        else if (oldForEncryption != forEncryption)
        {
            throw new IllegalArgumentException("cannot change encrypting state without providing key.");
        }

        this.L_Asterisk = new byte[16];
        hashCipher.processBlock(L_Asterisk, 0, L_Asterisk, 0);

        this.L_Dollar = OCB_double(L_Asterisk);

        this.L = new Vector();
        this.L.addElement(OCB_double(L_Dollar));

        /*
         * NONCE-DEPENDENT AND PER-ENCRYPTION/DECRYPTION INITIALISATION
         */

        int bottom = processNonce(N);

        int bits = bottom % 8, bytes = bottom / 8;
        if (bits == 0)
        {
            Array::copyOf(Stretch,  16);
        }
        else
        {
            for (int i = 0; i < 16; ++i)
            {
                int b1 = Stretch[bytes] & 0xff;
                int b2 = Stretch[++bytes] & 0xff;
                this.OffsetMAIN_0[i] = (byte)((b1 << bits) | (b2 >>> (8 - bits)));
            }
        }

        this.hashBlockPos = 0;
        this.mainBlockPos = 0;

        this.hashBlockCount = 0;
        this.mainBlockCount = 0;

        this.OffsetHASH = new byte[16];
        this.Sum = new byte[16];
        Array::copyOf(this.OffsetMAIN_0,  16);
        this.Checksum = new byte[16];

        if (initialAssociatedText != null)
        {
            processAADBytes(initialAssociatedText, 0, initialAssociatedText.size);
        }
    }

    public func processNonce(N: Array<Int8>): Int64 {
    let nonce: Array<Int8> = Array<Int8>(16)
    Array::copyOf(N,  N.size)
    nonce[0] = (byte)(macSize << 4)
    nonce[15 - N.size] |= 1
    let bottom: Int64 = nonce[15] & 0x3F
    nonce[15] &= 0xC0
    // * When used with incrementing nonces, the cipher is only applied once every 64 inits.
    // if (KtopInput == null || !Arrays.areEqual(nonce, KtopInput))        {
            byte[] Ktop = new byte[16];
            KtopInput = nonce;
            hashCipher.processBlock(KtopInput, 0, Ktop, 0);
            System.arraycopy(Ktop, 0, Stretch, 0, 16);
            for (int i = 0; i < 8; ++i)
            {
                Stretch[16 + i] = (byte)(Ktop[i] ^ Ktop[i + 1]);
            }
        }
    return bottom
    }

    public func getMac(): Array<Int8> {
    if (macBlock == null) {
        return Array<Int8>(macSize)
    }
    return Arrays.clone(macBlock)
    }

    public func getOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + mainBlockPos
    if (forEncryption) {
        return totalData + macSize
    }
    return (if(totalData < macSize) { 0 } else { totalData - macSize })
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    let totalData: Int64 = len + mainBlockPos
    if (!forEncryption)        {
            if (totalData < macSize) {
        return 0;
            }
            totalData -= macSize
    }
    return totalData - totalData % BLOCK_SIZE
    }

    public func processAADByte(input: Int8) {
    hashBlock[hashBlockPos] = input
    if (++hashBlockPos == hashBlock.size)        {
            processHashBlock() {
    }
    }

    public func processAADBytes(input: Array<Int8>, off: Int64, len: Int64) {
    for (i in 0..len) {
        hashBlock[hashBlockPos] = input[off + i]
        if (++hashBlockPos == hashBlock.size)            {
                processHashBlock() {
        }
    }
    }

    public func processByte(input: Int8, output: Array<Int8>, outOff: Int64): Int64 {
    mainBlock[mainBlockPos] = input
    if (++mainBlockPos == mainBlock.size)        {
            processMainBlock(output, outOff) {
        ;
            return BLOCK_SIZE
    }
    return 0
    }

    public func processBytes(input: Array<Int8>, inOff: Int64, len: Int64, output: Array<Int8>, outOff: Int64): Int64 {
    if (input.size < (inOff + len))        {
            throw new DataLengthException("Input buffer too short") {
    }
    let resultLen: Int64 = 0
    if (input == output && Arrays.segmentsOverlap(inOff, len, outOff, getUpdateOutputSize(len)))        {
            input = new byte[len];
            System.arraycopy(output, inOff, input, 0, len) {
        ;
            inOff = 0
    }
    for (i in 0..len) {
        mainBlock[mainBlockPos] = input[inOff + i]
        if (++mainBlockPos == mainBlock.size)            {
                processMainBlock(output, outOff + resultLen) {
            ;
                resultLen += BLOCK_SIZE
        }
    }
    return resultLen
    }

    public func doFinal(output: Array<Int8>, outOff: Int64): Int64 {
    // * For decryption, get the tag from the end of the message
    // byte[] tag = null;
    if (!forEncryption)        {
            if (mainBlockPos < macSize)
            {
                throw new InvalidCipherTextException("data too short");
            }
            mainBlockPos -= macSize;
            tag = new byte[macSize];
            System.arraycopy(mainBlock, mainBlockPos, tag, 0, macSize) {
    }
    // * HASH: Process any final partial block; compute final hash value
    // if (hashBlockPos > 0)        {
            OCB_extend(hashBlock, hashBlockPos);
            updateHASH(L_Asterisk);
        }
    // * OCB-ENCRYPT/OCB-DECRYPT: Process any final partial block
    // if (mainBlockPos > 0)        {
            if (forEncryption)
            {
                OCB_extend(mainBlock, mainBlockPos);
                xor(Checksum, mainBlock);
            }

            xor(OffsetMAIN, L_Asterisk);

            byte[] Pad = new byte[16];
            hashCipher.processBlock(OffsetMAIN, 0, Pad, 0);

            xor(mainBlock, Pad);

            if (output.length < (outOff + mainBlockPos))
            {
                throw new OutputLengthException("Output buffer too short");
            }
            System.arraycopy(mainBlock, 0, output, outOff, mainBlockPos);

            if (!forEncryption)
            {
                OCB_extend(mainBlock, mainBlockPos);
                xor(Checksum, mainBlock);
            }
        }
    // * OCB-ENCRYPT/OCB-DECRYPT: Compute raw tag
    // xor(Checksum, OffsetMAIN);
    xor(Checksum, L_Dollar)
    hashCipher.processBlock(Checksum, 0, Checksum, 0)
    xor(Checksum, Sum)
    this.macBlock = new byte[macSize]
    Array::copyOf(Checksum,  macSize)
    // * Validate or append tag and reset this cipher for the next run
    // int resultLen = mainBlockPos;
    if (forEncryption)        {
            if (output.size < (outOff + resultLen + macSize))
            {
                throw new OutputLengthException("Output buffer too short");
            }
            // Append tag to the message
            System.arraycopy(macBlock, 0, output, outOff + resultLen, macSize) {
        ;
            resultLen += macSize
    }
    else        {
            // Compare the tag from the message with the calculated one
            if (!Arrays.constantTimeAreEqual(macBlock, tag))
            {
                throw new InvalidCipherTextException("mac check in OCB failed");
            }
        }
    reset(false)
    return resultLen
    }

    public func reset() {
    reset(true)
    }

    public func clear(bs: Array<Int8>) {
    if (bs != null)        {
            bs.fill((byte)0) {
    }
    }

    public func getLSub(n: Int64): Array<Int8> {
    while (n >= L.size)        {
            L.addElement(OCB_double((byte[])L.lastElement())) {
    }
    return (L.elementAt(n) as Array<Int8>)
    }

    public func processHashBlock() {
    // * HASH: Process any whole blocks
    // updateHASH(getLSub(OCB_ntz(++hashBlockCount)));
    hashBlockPos = 0
    }

    public func processMainBlock(output: Array<Int8>, outOff: Int64) {
    if (output.size < (outOff + BLOCK_SIZE))        {
            throw new OutputLengthException("Output buffer too short") {
    }
    // * OCB-ENCRYPT/OCB-DECRYPT: Process any whole blocks
    // if (forEncryption)        {
            xor(Checksum, mainBlock);
            mainBlockPos = 0;
        }
    xor(OffsetMAIN, getLSub(OCB_ntz(++mainBlockCount)))
    xor(mainBlock, OffsetMAIN)
    mainCipher.processBlock(mainBlock, 0, mainBlock, 0)
    xor(mainBlock, OffsetMAIN)
    Array::copyOf(mainBlock,  16)
    if (!forEncryption)        {
            xor(Checksum, mainBlock);
            System.arraycopy(mainBlock, BLOCK_SIZE, mainBlock, 0, macSize) {
        ;
            mainBlockPos = macSize
    }
    }

    public func updateHASH(LSub: Array<Int8>) {
    xor(OffsetHASH, LSub)
    xor(hashBlock, OffsetHASH)
    hashCipher.processBlock(hashBlock, 0, hashBlock, 0)
    xor(Sum, hashBlock)
    }

    static public func OCB_double(block: Array<Int8>): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(16)
    let carry: Int64 = shiftLeft(block, result)
    // * NOTE: This construction is an attempt at a constant-time implementation.
    // result[15] ^= (0x87 >>> ((1 - carry) << 3));
    return result
    }

    static public func OCB_extend(block: Array<Int8>, pos: Int64) {
    block[pos] = (byte)0x80
    while (++pos < 16) {
        block[pos] = 0
    }
    }

    static public func OCB_ntz(x: Int64): Int64 {
    return Longs.numberOfTrailingZeros(x)
    }

    static public func shiftLeft(block: Array<Int8>, output: Array<Int8>): Int64 {
    let i: Int64 = 16
    let bit: Int64 = 0
    while (--i >= 0)        {
            int b = block[i] & 0xff;
            output[i] = (byte)((b << 1) | bit);
            bit = (b >>> 7) {
        & 1
    }
    return bit
    }

    static public func xor(block: Array<Int8>, val: Array<Int8>) {
    Bytes.xorTo(16, val, block)
    }

}