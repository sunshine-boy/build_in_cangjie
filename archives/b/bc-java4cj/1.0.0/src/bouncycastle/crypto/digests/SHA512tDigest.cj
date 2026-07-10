// SHA512tDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA512tDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Memoable
use bouncycastle::util::MemoableResetException
use bouncycastle::util::Pack

class SHA512tDigest {

    static public func readDigestLength(encodedState: Array<Int8>): Int64 {
    return Pack.bigEndianToInt(encodedState, encodedState.size - 5)
    }

    public func getAlgorithmName(): String {
    return "SHA-512/" + Integer.toString(digestLength * 8)
    }

    public func getDigestSize(): Int64 {
    return digestLength
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    longToBigEndian(H1, out, outOff, digestLength)
    longToBigEndian(H2, out, outOff + 8, digestLength - 8)
    longToBigEndian(H3, out, outOff + 16, digestLength - 16)
    longToBigEndian(H4, out, outOff + 24, digestLength - 24)
    longToBigEndian(H5, out, outOff + 32, digestLength - 32)
    longToBigEndian(H6, out, outOff + 40, digestLength - 40)
    longToBigEndian(H7, out, outOff + 48, digestLength - 48)
    longToBigEndian(H8, out, outOff + 56, digestLength - 56)
    reset()
    return digestLength
    }

    public func reset() {
    super.reset()
    // * initial hash values use the iv generation algorithm for t.
    // H1 = H1t;
    H2 = H2t
    H3 = H3t
    H4 = H4t
    H5 = H5t
    H6 = H6t
    H7 = H7t
    H8 = H8t
    }

    public func tIvGenerate(bitLength: Int64) {
    H1 = 0x6a09e667f3bcc908L ^ 0xa5a5a5a5a5a5a5a5L
    H2 = 0xbb67ae8584caa73bL ^ 0xa5a5a5a5a5a5a5a5L
    H3 = 0x3c6ef372fe94f82bL ^ 0xa5a5a5a5a5a5a5a5L
    H4 = 0xa54ff53a5f1d36f1L ^ 0xa5a5a5a5a5a5a5a5L
    H5 = 0x510e527fade682d1L ^ 0xa5a5a5a5a5a5a5a5L
    H6 = 0x9b05688c2b3e6c1fL ^ 0xa5a5a5a5a5a5a5a5L
    H7 = 0x1f83d9abfb41bd6bL ^ 0xa5a5a5a5a5a5a5a5L
    H8 = 0x5be0cd19137e2179L ^ 0xa5a5a5a5a5a5a5a5L
    update((byte)0x53)
    update((byte)0x48)
    update((byte)0x41)
    update((byte)0x2D)
    update((byte)0x35)
    update((byte)0x31)
    update((byte)0x32)
    update((byte)0x2F)
    if (bitLength > 100)        {
            update((byte)(bitLength / 100 + 0x30));
            bitLength = bitLength % 100;
            update((byte)(bitLength / 10 + 0x30));
            bitLength = bitLength % 10;
            update((byte)(bitLength + 0x30)) {
    }
    else if (bitLength > 10)        {
            update((byte)(bitLength / 10 + 0x30));
            bitLength = bitLength % 10;
            update((byte)(bitLength + 0x30));
        }
    else        {
            update((byte)(bitLength + 0x30));
        }
    finish()
    H1t = H1
    H2t = H2
    H3t = H3
    H4t = H4
    H5t = H5
    H6t = H6
    H7t = H7
    H8t = H8
    }

    static public func longToBigEndian(n: Int64, bs: Array<Int8>, off: Int64, max: Int64) {
    if (max > 0)        {
            intToBigEndian((int)(n >>> 32), bs, off, max);

            if (max > 4)
            {
                intToBigEndian((int)(n & 0xffffffffL), bs, off + 4, max - 4) {
        ;
            }
    }
    }

    static public func intToBigEndian(n: Int64, bs: Array<Int8>, off: Int64, max: Int64) {
    let num: Int64 = min(4, max)
    while (--num >= 0)        {
            int shift = 8 * (3 - num);
            bs[off + num] = (byte)(n >>> shift) {
    }
    }

    public func copy(): Memoable {
    return SHA512tDigest(this)
    }

    public func getEncodedState(): Array<Int8> {
    final int baseSize = getEncodedStateSize()
    let encoded: Array<Int8> = Array<Int8>(baseSize + 4 + 1)
    populateState(encoded)
    Pack.intToBigEndian(digestLength * 8, encoded, baseSize)
    encoded[encoded.size - 1] = (byte)purpose.ordinal()
    return encoded
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, this.getDigestSize() * 8, purpose)
    }

}