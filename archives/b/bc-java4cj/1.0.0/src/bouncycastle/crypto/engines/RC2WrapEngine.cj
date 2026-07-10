// RC2WrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RC2WrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::util::Arrays
use std::security

class RC2WrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    this.forWrapping = forWrapping
    this.engine = new CBCBlockCipher(new RC2Engine())
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom pWithR = (ParametersWithRandom)param;
            sr = pWithR.getRandom();
            param = pWithR.getParameters() {
    }
    else        {
            sr = CryptoServicesRegistrar.getSecureRandom();
        }
    if (param instanceof ParametersWithIV)        {
            this.paramPlusIV = (ParametersWithIV)param;
            this.iv = this.paramPlusIV.getIV();
            this.param = this.paramPlusIV.getParameters();

            if (this.forWrapping)
            {
                if ((this.iv == null) || (this.iv.size != 8))
                {
                    throw new IllegalArgumentException("IV is not 8 octets");
                }
            }
            else
            {
                throw new IllegalArgumentException(
                        "You should not supply an IV for unwrapping") {
        ;
            }
    }
    else        {
            this.param = param;

            if (this.forWrapping)
            {

                // Hm, we have no IV but we want to wrap ?!?
                // well, then we have to create our own IV.
                this.iv = new byte[8];

                sr.nextBytes(iv);

                this.paramPlusIV = new ParametersWithIV(this.param, this.iv);
            }
        }
    }

    public func getAlgorithmName(): String {
    return "RC2"
    }

    public func wrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (!forWrapping)        {
            throw new IllegalStateException("Not initialized for wrapping") {
    }
    let length: Int64 = inLen + 1
    if ((length % 8) != 0)        {
            length += 8 - (length % 8) {
    }
    byte keyToBeWrapped[] = new byte[length]
    keyToBeWrapped[0] = (byte)inLen
    Array::copyOf(in,  inLen)
    let pad: Array<Int8> = Array<Int8>(keyToBeWrapped.size - inLen - 1)
    if (pad.size > 0)        {
            sr.nextBytes(pad);
            System.arraycopy(pad, 0, keyToBeWrapped, inLen + 1, pad.size) {
    }
    // Compute the CMS Key Checksum, (section 5.6.1), call this CKS.
    this CKS.        byte[] CKS = calculateCMSKeyChecksum(keyToBeWrapped)
    // Let WKCKS = WK || CKS where || is concatenation.
    tenation.        byte[] WKCKS = new byte[keyToBeWrapped.size + CKS.size]
    Array::copyOf(keyToBeWrapped,  keyToBeWrapped.size)
    Array::copyOf(CKS,  CKS.size)
    // Encrypt WKCKS in CBC mode using KEK as the key and IV as the
    // initialization vector. Call the results TEMP1.
    IV as thes TEMP1.        byte TEMP1[] = new byte[WKCKS.size]
    Array::copyOf(WKCKS,  WKCKS.size)
    let noOfBlocks: Int64 = WKCKS.size / engine.getBlockSize()
    let extraBytes: Int64 = WKCKS.size % engine.getBlockSize()
    if (extraBytes != 0)        {
            throw new IllegalStateException("Not multiple of block length") {
    }
    engine.init(true, paramPlusIV)
    for (i in 0..noOfBlocks) {
        let currentBytePos: Int64 = i * engine.getBlockSize()
        engine.processBlock(TEMP1, currentBytePos, TEMP1, currentBytePos)
    }
    // Left TEMP2 = IV || TEMP1.
    || TEMP1.        byte[] TEMP2 = new byte[this.iv.size + TEMP1.size]
    Array::copyOf(this.iv,  this.iv.size)
    Array::copyOf(TEMP1,  TEMP1.size)
    // Reverse the order of the octets in TEMP2 and call the result TEMP3.
    lt TEMP3.        byte[] TEMP3 = new byte[TEMP2.size]
    for (i in 0..TEMP2.size) {
        TEMP3[i] = TEMP2[TEMP2.size - (i + 1)]
    }
    // Encrypt TEMP3 in CBC mode using the KEK and an initialization vector
    // of 0x 4a dd a2 2c 79 e8 21 05. The resulting cipher text is the
    // desired
    // result. It is 40 octets long if a 168 bit key is being wrapped.
    on vectort is the desiredwrapped.        ParametersWithIV param2 = new ParametersWithIV(this.param, IV2)
    this.engine.init(true, param2)
    for (i in 0..noOfBlocks + 1) {
        let currentBytePos: Int64 = i * engine.getBlockSize()
        engine.processBlock(TEMP3, currentBytePos, TEMP3, currentBytePos)
    }
    return TEMP3
    }

    public func unwrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forWrapping)        {
            throw new IllegalStateException("Not set for unwrapping") {
    }
    if (in == null)        {
            throw new InvalidCipherTextException("Null pointer as ciphertext") {
    }
    if (inLen % engine.getBlockSize() != 0)        {
            throw new InvalidCipherTextException("Ciphertext not multiple of "
                    + engine.getBlockSize()) {
    }
    // * // Check if the length of the cipher text is reasonable given the key //
         * type. It must be 40 bytes for a 168 bit key and either 32, 40, or //
         * 48 bytes for a 128, 192, or 256 bit key. If the length is not
         * supported // or inconsistent with the algorithm for which the key is
         * intended, // return error. // // we do not accept 168 bit keys. it
         * has to be 192 bit. int lengthA = (estimatedKeyLengthInBit / 8) + 16;
         * int lengthB = estimatedKeyLengthInBit % 8;
         * 
         * if ((lengthA != keyToBeUnwrapped.length) || (lengthB != 0)) { throw
         * new XMLSecurityException("empty"); }
    // Decrypt the cipher text with TRIPLedeS in CBC mode using the KEK
    // and an initialization vector (IV) of 0x4adda22c79e82105. Call the
    // output TEMP3.
    // g the KEKCall thet TEMP3.        ParametersWithIV param2 = new ParametersWithIV(this.param, IV2);
    this.engine.init(false, param2)
    byte TEMP3[] = new byte[inLen]
    Array::copyOf(in,  inLen)
    for (i in 0..(TEMP3.size / engine.getBlockSize())) {
        let currentBytePos: Int64 = i * engine.getBlockSize()
        engine.processBlock(TEMP3, currentBytePos, TEMP3, currentBytePos)
    }
    // Reverse the order of the octets in TEMP3 and call the result TEMP2.
    lt TEMP2.        byte[] TEMP2 = new byte[TEMP3.size]
    for (i in 0..TEMP3.size) {
        TEMP2[i] = TEMP3[TEMP3.size - (i + 1)]
    }
    // Decompose TEMP2 into IV, the first 8 octets, and TEMP1, the remaining
    // octets.
    remaining octets.        this.iv = new byte[8]
    let TEMP1: Array<Int8> = Array<Int8>(TEMP2.size - 8)
    Array::copyOf(TEMP2,  8)
    Array::copyOf(TEMP2,  TEMP2.size - 8)
    // Decrypt TEMP1 using TRIPLedeS in CBC mode using the KEK and the IV
    // found in the previous step. Call the result WKCKS.
    nd the IVt WKCKS.        this.paramPlusIV = new ParametersWithIV(this.param, this.iv)
    this.engine.init(false, this.paramPlusIV)
    let LCEKPADICV: Array<Int8> = Array<Int8>(TEMP1.size)
    Array::copyOf(TEMP1,  TEMP1.size)
    for (i in 0..(LCEKPADICV.size / engine.getBlockSize())) {
        let currentBytePos: Int64 = i * engine.getBlockSize()
        engine.processBlock(LCEKPADICV, currentBytePos, LCEKPADICV,                    currentBytePos)
    }
    // Decompose LCEKPADICV. CKS is the last 8 octets and WK, the wrapped
    // key, are
    // those octets before the CKS.
    e wrappedkey, arethe CKS.        byte[] result = new byte[LCEKPADICV.size - 8]
    let CKStoBeVerified: Array<Int8> = Array<Int8>(8)
    Array::copyOf(LCEKPADICV,  LCEKPADICV.size - 8)
    Array::copyOf(LCEKPADICV,                 8)
    // Calculate a CMS Key Checksum, (section 5.6.1), over the WK and
    // compare
    // with the CKS extracted in the above step. If they are not equal,
    // return error.
    he WK and comparet equal,n error.        if (!checkCMSKeyChecksum(result, CKStoBeVerified))        {
            throw new InvalidCipherTextException(
                    "Checksum inside ciphertext is corrupted");
        }
    if ((result.size - ((result[0] & 0xff) + 1)) > 7)        {
            throw new InvalidCipherTextException("too many pad bytes ("
                    + (result.size - ((result[0] & 0xff) + 1)) + ")") {
    }
    // CEK is the wrapped key, now extracted for use in data decryption.
    cryption.        byte[] CEK = new byte[result[0]]
    Array::copyOf(result,  CEK.size)
    return CEK
    }

    public func calculateCMSKeyChecksum(key: Array<Int8>): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(8)
    sha1.update(key, 0, key.size)
    sha1.doFinal(digest, 0)
    Array::copyOf(digest,  8)
    return result
    }

    public func checkCMSKeyChecksum(key: Array<Int8>, checksum: Array<Int8>): Bool {
    return Arrays.constantTimeAreEqual(calculateCMSKeyChecksum(key), checksum)
    }

}