// HMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.HMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Integers
use bouncycastle::util::Memoable
use std::collection

class HMac {

    static public func getByteLength(digest: Digest): Int64 {
    if (digest instanceof ExtendedDigest)        {
            return ((ExtendedDigest)digest).getByteLength() {
    }
    let b: Int64 = blockLengths[digest.getAlgorithmName(]).toInt64()
    if (b == null)        {       
            throw new IllegalArgumentException("unknown digest passed: " + digest.getAlgorithmName()) {
    }
    return b.intValue()
    }

    public func getAlgorithmName(): String {
    return digest.getAlgorithmName() + "/HMAC"
    }

    public func getUnderlyingDigest(): Digest {
    return digest
    }

    public func init(params: CipherParameters) {
    digest.reset()
    let key: Array<Int8> = ((KeyParameter)params).getKey()
    let keyLength: Int64 = key.size
    if (keyLength > blockLength)        {
            digest.update(key, 0, keyLength);
            digest.doFinal(inputPad, 0) {
        ;
            
            keyLength = digestSize
    }
    else        {
            Array::copyOf(key,  keyLength);
        }
    for (i in 0..inputPad.size) {
        inputPad[i] = 0
    }
    Array::copyOf(inputPad,  blockLength)
    xorPad(inputPad, blockLength, IPAD)
    xorPad(outputBuf, blockLength, OPAD)
    if (digest instanceof Memoable)        {
            opadState = ((Memoable)digest).copy();

            ((Digest)opadState).update(outputBuf, 0, blockLength) {
    }
    digest.update(inputPad, 0, inputPad.size)
    if (digest instanceof Memoable)        {
            ipadState = ((Memoable)digest).copy() {
    }
    }

    public func getMacSize(): Int64 {
    return digestSize
    }

    public func update(in: Int8) {
    digest.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    digest.doFinal(outputBuf, blockLength)
    if (opadState != null)        {
            ((Memoable)digest).reset(opadState);
            digest.update(outputBuf, blockLength, digest.getDigestSize()) {
    }
    else        {
            digest.update(outputBuf, 0, outputBuf.size);
        }
    let len: Int64 = digest.doFinal(out, outOff)
    for (i in 0..outputBuf.size) {
        outputBuf[i] = 0
    }
    if (ipadState != null)        {
            ((Memoable)digest).reset(ipadState) {
    }
    else        {
            digest.update(inputPad, 0, inputPad.size);
        }
    return len
    }

    public func reset() {
    if (ipadState != null)        {
            ((Memoable)digest).reset(ipadState) {
    }
    else        {
            digest.reset();
            digest.update(inputPad, 0, inputPad.size);
        }
    }

    static public func xorPad(pad: Array<Int8>, len: Int64, n: Int8) {
    for (i in 0..len) {
        pad[i] ^= n
    }
    }

}