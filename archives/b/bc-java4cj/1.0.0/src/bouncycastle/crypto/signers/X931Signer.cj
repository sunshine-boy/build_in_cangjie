// X931Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.X931Signer
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math

class X931Signer {

    public func init(forSigning: Bool, param: CipherParameters) {
    kParam = (RSAKeyParameters)param
    cipher.init(forSigning, kParam)
    keyBits = kParam.getModulus().bitLength()
    block = new byte[(keyBits + 7) / 8]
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
    digest.update(b)
    }

    public func reset() {
    digest.reset()
    }

    public func generateSignature(): Array<Int8> {
    createSignatureBlock(trailer)
    let t: BigInt = BigInt(1, cipher.processBlock(block, 0, block.size))
    clearBlock(block)
    t = t.min(kParam.getModulus().subtract(t))
    let size: Int64 = BigIntegers.getUnsignedByteLength(kParam.getModulus())
    return BigIntegers.asUnsignedByteArray(size, t)
    }

    public func createSignatureBlock(trailer: Int64) {
    let digSize: Int64 = digest.getDigestSize()
    var delta: Int64
    if (trailer == ISOTrailers.TRAILER_IMPLICIT)        {
            delta = block.size - digSize - 1;
            digest.doFinal(block, delta);
            block[block.size - 1] = (byte) {
        ISOTrailers.TRAILER_IMPLICIT
    }
    else        {
            delta = block.size - digSize - 2;
            digest.doFinal(block, delta);
            block[block.size - 2] = (byte)(trailer >>> 8);
            block[block.size - 1] = (byte)trailer;
        }
    block[0] = 0x6b
    var i = delta - 2
    while (i != 0) {
        block[i] = (byte)0xbb
        i--
    }
    block[delta - 1] = (byte)0xba
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    try        {
            block = cipher.processBlock(signature, 0, signature.size);
        }
    catch (Exception e)        {
            return false;
        }
    let t: BigInt = BigInt(1, block)
    var f: BigInt
    if ((t.intValue() & 15) == 12) {
        f = t
    }
    else        {
            t = kParam.getModulus().subtract(t);
            if ((t.intValue() & 15) == 12)
            {
                 f = t;
            }
            else
            {
                return false;
            }
        }
    createSignatureBlock(trailer)
    let fBlock: Array<Int8> = BigIntegers.asUnsignedByteArray(block.size, f)
    let rv: Bool = Arrays.constantTimeAreEqual(block, fBlock)
    // check for old NIST tool value
    ool value        if (trailer == ISOTrailers.TRAILER_SHA512_256 && !rv)        {
            block[block.size - 2] = (byte)0x40;   // old NIST CAVP tool value
            rv = Arrays.constantTimeAreEqual(block, fBlock);
        }
    clearBlock(block)
    clearBlock(fBlock)
    return rv
    }

}