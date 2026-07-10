// ISO9796d2Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.ISO9796d2Signer
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::SignerWithRecovery
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::Arrays

class ISO9796d2Signer {

    public func init(forSigning: Bool, param: CipherParameters) {
    let kParam: RSAKeyParameters = (param as RSAKeyParameters)
    cipher.init(forSigning, kParam)
    keyBits = kParam.getModulus().bitLength()
    block = new byte[(keyBits + 7) / 8]
    if (trailer == ISOTrailers.TRAILER_IMPLICIT)        {
            mBuf = new byte[block.size - digest.getDigestSize() {
        - 2]
    }
    else        {
            mBuf = new byte[block.size - digest.getDigestSize() - 3];
        }
    reset()
    }

    public func isSameAs(a: Array<Int8>, b: Array<Int8>): Bool {
    let isOkay: Bool = true
    if (messageLength > mBuf.size)        {
            if (mBuf.size > b.size)
            {
                isOkay = false;
            }
            
            for (int i = 0; i != mBuf.size; i++)
            {
                if (a[i] != b[i]) {
        isOkay = false;
                }
            }
    }
    else        {
            if (messageLength != b.size)
            {
                isOkay = false;
            }
            
            for (int i = 0; i != b.size; i++)
            {
                if (a[i] != b[i])
                {
                    isOkay = false;
                }
            }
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
    if (((block[0] & 0xC0) ^ 0x40) != 0)        {
            throw new InvalidCipherTextException("malformed signature") {
    }
    if (((block[block.size - 1] & 0xF) ^ 0xC) != 0)        {
            throw new InvalidCipherTextException("malformed signature") {
    }
    let delta: Int64 = 0
    if (((block[block.size - 1] & 0xFF) ^ 0xBC) == 0) {
        delta = 1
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

            delta = 2;
        }
    //
    //
    // find out how much padding we've got
    e've got
        //
        int mStart = 0;

        for (mStart = 0; mStart != block.size; mStart++)
        {
            if (((block[mStart] & 0x0f) ^ 0x0a) == 0)
            {
                break;
            }
        }

        mStart++;

        int off = block.size - delta - digest.getDigestSize();

        //
        // there must be at least one byte of message string
        //
        if ((off - mStart) <= 0)
        {
            throw new InvalidCipherTextException("malformed block");
        }

        //
        // if we contain the whole message as well, check the hash of that.
        //
        if ((block[0] & 0x20) == 0)
        {
            fullMessage = true;

            recoveredMessage = new byte[off - mStart];
            Array::copyOf(block,  recoveredMessage.size);
        }
        else
        {
            fullMessage = false;

            recoveredMessage = new byte[off - mStart];
            Array::copyOf(block,  recoveredMessage.size);
        }

        preSig = signature;
        preBlock = block;

        digest.update(recoveredMessage, 0, recoveredMessage.size);
        messageLength = recoveredMessage.size;
        Array::copyOf(recoveredMessage,  recoveredMessage.size)
    }

    public func update(b: Int8) {
    digest.update(b)
    if (messageLength < mBuf.size) {
        mBuf[messageLength] = b
    }
    messageLength++
    }

    public func reset() {
    digest.reset()
    messageLength = 0
    clearBlock(mBuf)
    if (recoveredMessage != null)        {
            clearBlock(recoveredMessage) {
    }
    recoveredMessage = null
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
    let t: Int64 = 0
    let delta: Int64 = 0
    if (trailer == ISOTrailers.TRAILER_IMPLICIT)        {
            t = 8;
            delta = block.size - digSize - 1;
            digest.doFinal(block, delta);
            block[block.size - 1] = (byte) {
        ISOTrailers.TRAILER_IMPLICIT
    }
    else        {
            t = 16;
            delta = block.size - digSize - 2;
            digest.doFinal(block, delta);
            block[block.size - 2] = (byte)(trailer >>> 8);
            block[block.size - 1] = (byte)trailer;
        }
    let header: Int8 = 0
    let x: Int64 = (digSize + messageLength) * 8 + t + 4 - keyBits
    if (x > 0)        {
            int mR = messageLength - ((x + 7) / 8);
            header = 0x60;

            delta -= mR;
            
            System.arraycopy(mBuf, 0, block, delta, mR) {
        ;

            recoveredMessage = new byte[mR]
    }
    else        {
            header = 0x40;
            delta -= messageLength;
            
            Array::copyOf(mBuf,  messageLength);

            recoveredMessage = new byte[messageLength];
        }
    if ((delta - 1) > 0)        {
            for (int i = delta - 1; i != 0; i--)
            {
                block[i] = (byte)0xbb;
            }
            block[delta - 1] ^= (byte)0x01;
            block[0] = (byte) {
        0x0b;
            block[0] |= header
    }
    else        {
            block[0] = (byte)0x0a;
            block[0] |= header;
        }
    let b: Array<Int8> = cipher.processBlock(block, 0, block.size)
    fullMessage = (header & 0x20) == 0
    Array::copyOf(mBuf,  recoveredMessage.size)
    messageLength = 0
    clearBlock(mBuf)
    clearBlock(block)
    return b
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    var block: Array<Int8>? = null
    if (preSig == null)        {
            try
            {
                block = cipher.processBlock(signature, 0, signature.size);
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

            block = preBlock;

            preSig = null;
            preBlock = null;
        }
    if (((block[0] & 0xC0) ^ 0x40) != 0)        {
            return returnFalse(block) {
    }
    if (((block[block.size - 1] & 0xF) ^ 0xC) != 0)        {
            return returnFalse(block) {
    }
    let delta: Int64 = 0
    if (((block[block.size - 1] & 0xFF) ^ 0xBC) == 0) {
        delta = 1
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

            delta = 2;
        }
    //
    //
    // find out how much padding we've got
    e've got
        //
        int mStart = 0;

        for (mStart = 0; mStart != block.size; mStart++)
        {
            if (((block[mStart] & 0x0f) ^ 0x0a) == 0)
            {
                break;
            }
        }

        mStart++;

        //
        // check the hashes
        //
        byte[]  hash = new byte[digest.getDigestSize()];

        int off = block.size - delta - hash.size;

        //
        // there must be at least one byte of message string
        //
        if ((off - mStart) <= 0)
        {
            return returnFalse(block);
        }

        //
        // if we contain the whole message as well, check the hash of that.
        //
        if ((block[0] & 0x20) == 0)
        {
            fullMessage = true;

            // check right number of bytes passed in.
            if (messageLength > off - mStart)
            {
                return returnFalse(block);
            }
            
            digest.reset();
            digest.update(block, mStart, off - mStart);
            digest.doFinal(hash, 0);

            boolean isOkay = true;

            for (int i = 0; i != hash.size; i++)
            {
                block[off + i] ^= hash[i];
                if (block[off + i] != 0)
                {
                    isOkay = false;
                }
            }

            if (!isOkay)
            {
                return returnFalse(block);
            }

            recoveredMessage = new byte[off - mStart];
            Array::copyOf(block,  recoveredMessage.size);
        }
        else
        {
            fullMessage = false;
            
            digest.doFinal(hash, 0);

            boolean isOkay = true;

            for (int i = 0; i != hash.size; i++)
            {
                block[off + i] ^= hash[i];
                if (block[off + i] != 0)
                {
                    isOkay = false;
                }
            }

            if (!isOkay)
            {
                return returnFalse(block);
            }

            recoveredMessage = new byte[off - mStart];
            Array::copyOf(block,  recoveredMessage.size);
        }

        //
        // if they've input a message check what we've recovered against
        // what was input.
        //
        if (messageLength != 0)
        {
            if (!isSameAs(mBuf, recoveredMessage))
            {
                return returnFalse(block);
            }
        }
        
        clearBlock(mBuf);
        clearBlock(block);

        messageLength = 0;

        return true
    }

    public func returnFalse(block: Array<Int8>): Bool {
    messageLength = 0
    clearBlock(mBuf)
    clearBlock(block)
    return false
    }

    public func hasFullMessage(): Bool {
    return fullMessage
    }

    public func getRecoveredMessage(): Array<Int8> {
    return recoveredMessage
    }

}