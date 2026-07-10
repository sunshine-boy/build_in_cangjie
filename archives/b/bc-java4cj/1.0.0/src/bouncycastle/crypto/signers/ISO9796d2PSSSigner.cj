// ISO9796d2PSSSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.ISO9796d2PSSSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::SignerWithRecovery
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::ParametersWithSalt
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::Arrays
use std::security

class ISO9796d2PSSSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    var kParam: RSAKeyParameters
    let lengthOfSalt: Int64 = saltLength
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom p = (ParametersWithRandom)param;

            kParam = (RSAKeyParameters)p.getParameters();
            random = forSigning ? p.getRandom() {
        : null;
            standardSalt = null
    }
    else if (param instanceof ParametersWithSalt)        {
            ParametersWithSalt p = (ParametersWithSalt)param;

            kParam = (RSAKeyParameters)p.getParameters();
            random = null;
            standardSalt = p.getSalt();
            lengthOfSalt = standardSalt.size;
            if (standardSalt.size != saltLength)
            {
                throw new IllegalArgumentException("Fixed salt is of wrong length");
            }
        }
    else        {
            kParam = (RSAKeyParameters)param;
            random = forSigning ? CryptoServicesRegistrar.getSecureRandom() : null;
            standardSalt = null;
        }
    cipher.init(forSigning, kParam)
    keyBits = kParam.getModulus().bitLength()
    block = new byte[(keyBits + 7) / 8]
    if (trailer == ISOTrailers.TRAILER_IMPLICIT)        {
            mBuf = new byte[block.size - digest.getDigestSize() {
        - lengthOfSalt - 1 - 1]
    }
    else        {
            mBuf = new byte[block.size - digest.getDigestSize() - lengthOfSalt - 1 - 2];
        }
    reset()
    }

    public func isSameAs(a: Array<Int8>, b: Array<Int8>): Bool {
    let isOkay: Bool = true
    if (messageLength != b.size) {
        isOkay = false
    }
    var i = 0
    while (i != b.size) {
        if (a[i] != b[i]) {
            isOkay = false
        }
        i++
    }
    return isOkay
    }

    public func clearBlock(block: Array<Int8>) {
    var i = 0
    while (i != block.size) {
        block[i] = 0
        i++
    }
    }

    public func updateWithRecoveredMessage(signature: Array<Int8>) {
    let block: Array<Int8> = cipher.processBlock(signature, 0, signature.size)
    //
    //
    // adjust block size for leading zeroes if necessary
    //
    ecessary      //        if (block.size < (keyBits + 7) / 8)        {
            byte[] tmp = new byte[(keyBits + 7) / 8];

            Array::copyOf(block,  block.size);
            clearBlock(block);
            block = tmp;
        }
    var tLength: Int64
    if (((block[block.size - 1] & 0xFF) ^ 0xBC) == 0) {
        tLength = 1
    }
    else        {
            int sigTrail = ((block[block.size - 2] & 0xFF) << 8) | (block[block.size - 1] & 0xFF);

            Integer trailerObj = ISOTrailers.getTrailer(digest);

            if (trailerObj != null)
            {
                int trailer = trailerObj.intValue();
                if (sigTrail != trailer)
                {
                    if (!(trailer == ISOTrailers.TRAILER_SHA512_256 && sigTrail == 0x40CC))
                    {
                        throw new IllegalStateException("signer initialised with wrong digest for trailer " + sigTrail);
                    }
                }
            }
            else
            {
                throw new IllegalArgumentException("unrecognised hash in signature");
            }

            tLength = 2;
        }
    //
    //
    // calculate H(m2)
    //
    te H(m2)      //        byte[] m2Hash = new byte[hLen]
    digest.doFinal(m2Hash, 0)
    //
    //
    // remove the mask
    //
    the mask      //        byte[] dbMask = maskGeneratorFunction1(block, block.size - hLen - tLength, hLen, block.size - hLen - tLength)
    var i = 0
    while (i != dbMask.size) {
        block[i] ^= dbMask[i]
        i++
    }
    block[0] &= 0x7f
    //
    //
    // find out how much padding we've got
    e've got
        //
        int mStart = 0;
        for (; mStart != block.size; mStart++)
        {
            if (block[mStart] == 0x01)
            {
                break;
            }
        }

        mStart++;

        if (mStart >= block.size)
        {
            clearBlock(block);
        }

        fullMessage = (mStart > 1);

        recoveredMessage = new byte[dbMask.size - mStart - saltLength];

        Array::copyOf(block,  recoveredMessage.size);
        Array::copyOf(recoveredMessage,  recoveredMessage.size);

        preSig = signature;
        preBlock = block;
        preMStart = mStart;
        preTLength = tLength
    }

    public func update(b: Int8) {
    if (preSig == null && messageLength < mBuf.size) {
        mBuf[messageLength++] = b
    }
    else        {
            digest.update(b);
        }
    }

    public func reset() {
    digest.reset()
    messageLength = 0
    if (mBuf != null)        {
            clearBlock(mBuf) {
    }
    if (recoveredMessage != null)        {
            clearBlock(recoveredMessage) {
        ;
            recoveredMessage = null
    }
    fullMessage = false
    if (preSig != null)        {
            preSig = null;
            clearBlock(preBlock) {
        ;
            preBlock = null
    }
    }

    public func generateSignature(): Array<Int8> {
    let digSize: Int64 = digest.getDigestSize()
    let m2Hash: Array<Int8> = Array<Int8>(digSize)
    digest.doFinal(m2Hash, 0)
    let C: Array<Int8> = Array<Int8>(8)
    LtoOSP(messageLength * 8L, C)
    digest.update(C, 0, C.size)
    digest.update(mBuf, 0, messageLength)
    digest.update(m2Hash, 0, m2Hash.size)
    var salt: Array<Int8>
    if (standardSalt != null) {
        salt = standardSalt
    }
    else        {
            salt = new byte[saltLength];
            random.nextBytes(salt);
        }
    digest.update(salt, 0, salt.size)
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    let tLength: Int64 = 2
    if (trailer == ISOTrailers.TRAILER_IMPLICIT) {
        tLength = 1
    }
    let off: Int64 = block.size - messageLength - salt.size - hLen - tLength - 1
    block[off] = 0x01
    Array::copyOf(mBuf,  messageLength)
    Array::copyOf(salt,  salt.size)
    let dbMask: Array<Int8> = maskGeneratorFunction1(hash, 0, hash.size, block.size - hLen - tLength)
    var i = 0
    while (i != dbMask.size) {
        block[i] ^= dbMask[i]
        i++
    }
    Array::copyOf(hash,  hLen)
    if (trailer == ISOTrailers.TRAILER_IMPLICIT)        {
            block[block.size - 1] = (byte) {
        ISOTrailers.TRAILER_IMPLICIT
    }
    else        {
            block[block.size - 2] = (byte)(trailer >>> 8);
            block[block.size - 1] = (byte)trailer;
        }
    block[0] &= 0x7f
    let b: Array<Int8> = cipher.processBlock(block, 0, block.size)
    recoveredMessage = new byte[messageLength]
    fullMessage = (messageLength <= mBuf.size)
    Array::copyOf(mBuf,  recoveredMessage.size)
    clearBlock(mBuf)
    clearBlock(block)
    messageLength = 0
    return b
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    //
    //
    // calculate H(m2)
    //
    te H(m2)      //        byte[] m2Hash = new byte[hLen]
    digest.doFinal(m2Hash, 0)
    var block: Array<Int8>
    var tLength: Int64
    let mStart: Int64 = 0
    if (preSig == null)        {
            try
            {
                updateWithRecoveredMessage(signature);
            }
            catch (Exception e) {
        return false;
            }
    }
    else        {
            if (!Arrays.areEqual(preSig, signature))
            {
                throw new IllegalStateException("updateWithRecoveredMessage called on different signature");
            }
        }
    block = preBlock
    mStart = preMStart
    tLength = preTLength
    preSig = null
    preBlock = null
    //
    //
    // check the hashes
    //
    e hashes      //        byte[] C = new byte[8]
    LtoOSP(recoveredMessage.size * 8L, C)
    digest.update(C, 0, C.size)
    if (recoveredMessage.size != 0)        {
            digest.update(recoveredMessage, 0, recoveredMessage.size) {
    }
    digest.update(m2Hash, 0, m2Hash.size)
    // Update for the salt
    the salt        if (standardSalt != null)        {
            digest.update(standardSalt, 0, standardSalt.size);
        }
    else        {
            digest.update(block, mStart + recoveredMessage.size, saltLength);
        }
    let hash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(hash, 0)
    let off: Int64 = block.size - tLength - hash.size
    let isOkay: Bool = true
    var i = 0
    while (i != hash.size) {
        if (hash[i] != block[off + i]) {
            isOkay = false
        }
        i++
    }
    clearBlock(block)
    clearBlock(hash)
    if (!isOkay)        {
            fullMessage = false;
            messageLength = 0;
            clearBlock(recoveredMessage) {
        ;
            return false
    }
    //
    //
    // if they've input a message check what we've recovered against
    // what was input.
    //
    againsts input.      //        if (messageLength != 0)        {
            if (!isSameAs(mBuf, recoveredMessage))
            {
                messageLength = 0;
                clearBlock(mBuf);
                return false;
            }

        }
    messageLength = 0
    clearBlock(mBuf)
    return true
    }

    public func hasFullMessage(): Bool {
    return fullMessage
    }

    public func getRecoveredMessage(): Array<Int8> {
    return recoveredMessage
    }

    public func ItoOSP(i: Int64, sp: Array<Int8>) {
    sp[0] = (byte)(i >>> 24)
    sp[1] = (byte)(i >>> 16)
    sp[2] = (byte)(i >>> 8)
    sp[3] = (byte)(i >>> 0)
    }

    public func LtoOSP(l: Int64, sp: Array<Int8>) {
    sp[0] = (byte)(l >>> 56)
    sp[1] = (byte)(l >>> 48)
    sp[2] = (byte)(l >>> 40)
    sp[3] = (byte)(l >>> 32)
    sp[4] = (byte)(l >>> 24)
    sp[5] = (byte)(l >>> 16)
    sp[6] = (byte)(l >>> 8)
    sp[7] = (byte)(l >>> 0)
    }

    public func maskGeneratorFunction1(Z: Array<Int8>, zOff: Int64, zLen: Int64, length: Int64): Array<Int8> {
    let mask: Array<Int8> = Array<Int8>(length)
    let hashBuf: Array<Int8> = Array<Int8>(hLen)
    let C: Array<Int8> = Array<Int8>(4)
    let counter: Int64 = 0
    digest.reset()
    while (counter < (length / hLen))        {
            ItoOSP(counter, C);

            digest.update(Z, zOff, zLen);
            digest.update(C, 0, C.size);
            digest.doFinal(hashBuf, 0);

            System.arraycopy(hashBuf, 0, mask, counter * hLen, hLen) {
        counter++
    }
    if ((counter * hLen) < length)        {
            ItoOSP(counter, C);

            digest.update(Z, zOff, zLen);
            digest.update(C, 0, C.size);
            digest.doFinal(hashBuf, 0);

            Array::copyOf(hashBuf,  mask.size - (counter * hLen)) {
    }
    return mask
    }

}