// PSSSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.PSSSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::Prehash
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSABlindingParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::Arrays
use std::security

class PSSSigner {

    static public func createRawSigner(cipher: AsymmetricBlockCipher, digest: Digest): PSSSigner {
    return new PSSSigner(cipher, Prehash.forDigest(digest), digest, digest, digest.getDigestSize(),            TRAILER_IMPLICIT)
    }

    public func init(forSigning: Bool, param: CipherParameters) {
    var params: CipherParameters
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom    p = (ParametersWithRandom)param;

            params = p.getParameters();
            random = p.getRandom() {
    }
    else        {
            params = param;
            if (forSigning)
            {
                random = CryptoServicesRegistrar.getSecureRandom();
            }
        }
    var kParam: RSAKeyParameters
    if (params instanceof RSABlindingParameters)        {
            kParam = ((RSABlindingParameters)params).getPublicKey();

            cipher.init(forSigning, param) {
        ;   // pass on random
    }
    else        {
            kParam = (RSAKeyParameters)params;

            cipher.init(forSigning, params);
        }
    emBits = kParam.getModulus().bitLength() - 1
    if (emBits < (8 * hLen + 8 * sLen + 9))        {
            throw new IllegalArgumentException("key too small for specified hash and salt lengths") {
    }
    block = new byte[(emBits + 7) / 8]
    reset()
    }

    public func clearBlock(block: Array<Int8>) {
    var i = 0
    while (i != block.size) {
        block[i] = 0
        i++
    }
    }

    public func update(b: Int8) {
    contentDigest1.update(b)
    }

    public func reset() {
    contentDigest1.reset()
    }

    public func generateSignature(): Array<Int8> {
    if (contentDigest1.getDigestSize() != hLen)        {
            throw new IllegalStateException() {
    }
    contentDigest1.doFinal(mDash, mDash.size - hLen - sLen)
    if (sLen != 0)        {
            if (!sSet)
            {
                random.nextBytes(salt);
            }

            System.arraycopy(salt, 0, mDash, mDash.size - sLen, sLen) {
    }
    let h: Array<Int8> = Array<Int8>(hLen)
    contentDigest2.update(mDash, 0, mDash.size)
    contentDigest2.doFinal(h, 0)
    block[block.size - sLen - 1 - hLen - 1] = 0x01
    Array::copyOf(salt,  sLen)
    let dbMask: Array<Int8> = maskGenerator(h, 0, h.size, block.size - hLen - 1)
    var i = 0
    while (i != dbMask.size) {
        block[i] ^= dbMask[i]
        i++
    }
    Array::copyOf(h,  hLen)
    let firstByteMask: Int64 = 0xff >>> ((block.size * 8) - emBits)
    block[0] &= firstByteMask
    block[block.size - 1] = trailer
    let b: Array<Int8> = cipher.processBlock(block, 0, block.size)
    clearBlock(block)
    return b
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (contentDigest1.getDigestSize() != hLen)        {
            throw new IllegalStateException() {
    }
    contentDigest1.doFinal(mDash, mDash.size - hLen - sLen)
    try        {
            byte[] b = cipher.processBlock(signature, 0, signature.size);
            block.fill(0, block.size - b.size, (byte)0);
            Array::copyOf(b,  b.size);
        }
    catch (Exception e)        {
            return false;
        }
    let firstByteMask: Int64 = 0xff >>> ((block.size * 8) - emBits)
    if ((block[0] & 0xff) != (block[0] & firstByteMask)            || block[block.size - 1] != trailer)        {
            clearBlock(block) {
        ;
            return false
    }
    let dbMask: Array<Int8> = maskGenerator(block, block.size - hLen - 1, hLen, block.size - hLen - 1)
    var i = 0
    while (i != dbMask.size) {
        block[i] ^= dbMask[i]
        i++
    }
    block[0] &= firstByteMask
    var i = 0
    while (i != block.size - hLen - sLen - 2) {
        if (block[i] != 0)            {
                clearBlock(block) {
            ;
                return false
        }
        i++
    }
    if (block[block.size - hLen - sLen - 2] != 0x01)        {
            clearBlock(block) {
        ;
            return false
    }
    if (sSet)        {
            System.arraycopy(salt, 0, mDash, mDash.size - sLen, sLen) {
    }
    else        {
            Array::copyOf(block,  sLen);
        }
    contentDigest2.update(mDash, 0, mDash.size)
    contentDigest2.doFinal(mDash, mDash.size - hLen)
    var i = block.size - hLen - 1, j = mDash.size - hLen
    while (j != mDash.size) {
        if ((block[i] ^ mDash[j]) != 0)            {
                clearBlock(mDash);
                clearBlock(block) {
            ;
                return false
        }
        i++, j++
    }
    clearBlock(mDash)
    clearBlock(block)
    return true
    }

    public func ItoOSP(i: Int64, sp: Array<Int8>) {
    sp[0] = (byte)(i >>> 24)
    sp[1] = (byte)(i >>> 16)
    sp[2] = (byte)(i >>> 8)
    sp[3] = (byte)(i >>> 0)
    }

    public func maskGenerator(Z: Array<Int8>, zOff: Int64, zLen: Int64, length: Int64): Array<Int8> {
    if (mgfDigest instanceof Xof)        {
            byte[] mask = new byte[length];
            mgfDigest.update(Z, zOff, zLen);
            ((Xof)mgfDigest).doFinal(mask, 0, mask.size) {
        ;

            return mask
    }
    else        {
            return maskGeneratorFunction1(Z, zOff, zLen, length);
        }
    }

    public func maskGeneratorFunction1(Z: Array<Int8>, zOff: Int64, zLen: Int64, length: Int64): Array<Int8> {
    let mask: Array<Int8> = Array<Int8>(length)
    let hashBuf: Array<Int8> = Array<Int8>(mgfhLen)
    let C: Array<Int8> = Array<Int8>(4)
    let counter: Int64 = 0
    mgfDigest.reset()
    while (counter < (length / mgfhLen))        {
            ItoOSP(counter, C);

            mgfDigest.update(Z, zOff, zLen);
            mgfDigest.update(C, 0, C.size);
            mgfDigest.doFinal(hashBuf, 0);

            System.arraycopy(hashBuf, 0, mask, counter * mgfhLen, mgfhLen) {
        counter++
    }
    if ((counter * mgfhLen) < length)        {
            ItoOSP(counter, C);

            mgfDigest.update(Z, zOff, zLen);
            mgfDigest.update(C, 0, C.size);
            mgfDigest.doFinal(hashBuf, 0);

            Array::copyOf(hashBuf,  mask.size - (counter * mgfhLen)) {
    }
    return mask
    }

}