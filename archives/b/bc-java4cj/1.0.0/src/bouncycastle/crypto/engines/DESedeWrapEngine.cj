// DESedeWrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.DESedeWrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::util::Arrays
use std::security

class DESedeWrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    this.forWrapping = forWrapping
    this.engine = new CBCBlockCipher(new DESedeEngine())
    var sr: SecureRandom
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom pr = (ParametersWithRandom) param;
            param = pr.getParameters();
            sr = pr.getRandom() {
    }
    else        {
            sr = CryptoServicesRegistrar.getSecureRandom();
        }
    if (param instanceof KeyParameter)        {
            this.param = (KeyParameter)param;

            if (this.forWrapping)
            {

                // Hm, we have no IV but we want to wrap ?!?
                // well, then we have to create our own IV.
                this.iv = new byte[8];
                sr.nextBytes(iv);

                this.paramPlusIV = new ParametersWithIV(this.param, this.iv) {
        ;
            }
    }
    else if (param instanceof ParametersWithIV)        {
            this.paramPlusIV = (ParametersWithIV)param;
            this.iv = this.paramPlusIV.getIV();
            this.param = (KeyParameter)this.paramPlusIV.getParameters();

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
                        "You should not supply an IV for unwrapping");
            }
        }
    }

    public func getAlgorithmName(): String {
    return "DESede"
    }

    public func wrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (!forWrapping)       {
         throw new IllegalStateException("Not initialized for wrapping") {
    }
    byte keyToBeWrapped[] = new byte[inLen]
    Array::copyOf(in,  inLen)
    // Compute the CMS Key Checksum, (section 5.6.1), call this CKS.
    is CKS.      byte[] CKS = calculateCMSKeyChecksum(keyToBeWrapped)
    // Let WKCKS = WK || CKS where || is concatenation.
    nation.      byte[] WKCKS = new byte[keyToBeWrapped.size + CKS.size]
    Array::copyOf(keyToBeWrapped,  keyToBeWrapped.size)
    Array::copyOf(CKS,  CKS.size)
    // Encrypt WKCKS in CBC mode using KEK as the key and IV as the
    // initialization vector. Call the results TEMP1.
    as theTEMP1.      int blockSize = engine.getBlockSize()
    if (WKCKS.size % blockSize != 0)       {
         throw new IllegalStateException("Not multiple of block length") {
    }
    engine.init(true, paramPlusIV)
    byte TEMP1[] = new byte[WKCKS.size]
    var currentBytePos = 0
    while (currentBytePos != WKCKS.size) {
        engine.processBlock(WKCKS, currentBytePos, TEMP1, currentBytePos)
        currentBytePos += blockSize
    }
    // Let TEMP2 = IV || TEMP1.
    TEMP1.      byte[] TEMP2 = new byte[this.iv.size + TEMP1.size]
    Array::copyOf(this.iv,  this.iv.size)
    Array::copyOf(TEMP1,  TEMP1.size)
    // Reverse the order of the octets in TEMP2.
    TEMP2.      Arrays.reverseInPlace(TEMP2)
    // Encrypt TEMP3 in CBC mode using the KEK and an initialization vector
    // of 0x 4a dd a2 2c 79 e8 21 05. The resulting cipher text is the desired
    // result. It is 40 octets long if a 168 bit key is being wrapped.
    vectoresiredapped.      ParametersWithIV param2 = new ParametersWithIV(this.param, IV2)
    this.engine.init(true, param2)
    var currentBytePos = 0
    while (currentBytePos != TEMP2.size) {
        engine.processBlock(TEMP2, currentBytePos, TEMP2, currentBytePos)
        currentBytePos += blockSize
    }
    return TEMP2
    }

    public func unwrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forWrapping)        {
            throw new IllegalStateException("Not set for unwrapping") {
    }
    if (in == null)        {
            throw new InvalidCipherTextException("Null pointer as ciphertext") {
    }
    final int blockSize = engine.getBlockSize()
    if (inLen % blockSize != 0)        {
            throw new InvalidCipherTextException("Ciphertext not multiple of " + blockSize) {
    }
    // // Check if the length of the cipher text is reasonable given the key
      // type. It must be 40 bytes for a 168 bit key and either 32, 40, or
      // 48 bytes for a 128, 192, or 256 bit key. If the length is not supported
      // or inconsistent with the algorithm for which the key is intended,
      // return error.
      //
      // we do not accept 168 bit keys. it has to be 192 bit.
      int lengthA = (estimatedKeyLengthInBit / 8) + 16;
      int lengthB = estimatedKeyLengthInBit % 8;

      if ((lengthA != keyToBeUnwrapped.length) || (lengthB != 0)) {
         throw new XMLSecurityException("empty");
      }
    // Decrypt the cipher text with TRIPLedeS in CBC mode using the KEK
    // and an initialization vector (IV) of 0x4adda22c79e82105. Call the output TEMP3.
    // the KEKTEMP3.      ParametersWithIV param2 = new ParametersWithIV(this.param, IV2);
    this.engine.init(false, param2)
    byte TEMP2[] = new byte[inLen]
    var currentBytePos = 0
    while (currentBytePos != inLen) {
        engine.processBlock(in, inOff + currentBytePos, TEMP2, currentBytePos)
        currentBytePos += blockSize
    }
    // Reverse the order of the octets in TEMP2.
    TEMP2.      Arrays.reverseInPlace(TEMP2)
    // Decompose TEMP2 into IV, the first 8 octets, and TEMP1, the remaining octets.
    octets.      this.iv = new byte[8]
    let TEMP1: Array<Int8> = Array<Int8>(TEMP2.size - 8)
    Array::copyOf(TEMP2,  8)
    Array::copyOf(TEMP2,  TEMP2.size - 8)
    // Decrypt TEMP1 using TRIPLedeS in CBC mode using the KEK and the IV
    // found in the previous step. Call the result WKCKS.
    the IVWKCKS.      this.paramPlusIV = new ParametersWithIV(this.param, this.iv)
    this.engine.init(false, this.paramPlusIV)
    let WKCKS: Array<Int8> = Array<Int8>(TEMP1.size)
    var currentBytePos = 0
    while (currentBytePos != WKCKS.size) {
        engine.processBlock(TEMP1, currentBytePos, WKCKS, currentBytePos)
        currentBytePos += blockSize
    }
    // Decompose WKCKS. CKS is the last 8 octets and WK, the wrapped key, are
    // those octets before the CKS.
    ey, aree CKS.      byte[] result = new byte[WKCKS.size - 8]
    let CKStoBeVerified: Array<Int8> = Array<Int8>(8)
    Array::copyOf(WKCKS,  WKCKS.size - 8)
    Array::copyOf(WKCKS,  8)
    // Calculate a CMS Key Checksum, (section 5.6.1), over the WK and compare
    // with the CKS extracted in the above step. If they are not equal, return error.
    compareerror.      if (!checkCMSKeyChecksum(result, CKStoBeVerified))       {
         throw new InvalidCipherTextException(
            "Checksum inside ciphertext is corrupted");
      }
    // WK is the wrapped key, now extracted for use in data decryption.
    yption.      return result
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