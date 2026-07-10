// SHA512Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA512Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class SHA512Digest {

    public func getAlgorithmName(): String {
    return "SHA-512"
    }

    public func getDigestSize(): Int64 {
    return DIGEST_LENGTH
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    finish()
    Pack.longToBigEndian(H1, out, outOff)
    Pack.longToBigEndian(H2, out, outOff + 8)
    Pack.longToBigEndian(H3, out, outOff + 16)
    Pack.longToBigEndian(H4, out, outOff + 24)
    Pack.longToBigEndian(H5, out, outOff + 32)
    Pack.longToBigEndian(H6, out, outOff + 40)
    Pack.longToBigEndian(H7, out, outOff + 48)
    Pack.longToBigEndian(H8, out, outOff + 56)
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    super.reset()
    // SHA-512 initial hash value
         * The first 64 bits of the fractional parts of the square roots
         * of the first eight prime numbers
    // H1 = 0x6a09e667f3bcc908L;
    H2 = 0xbb67ae8584caa73bL
    H3 = 0x3c6ef372fe94f82bL
    H4 = 0xa54ff53a5f1d36f1L
    H5 = 0x510e527fade682d1L
    H6 = 0x9b05688c2b3e6c1fL
    H7 = 0x1f83d9abfb41bd6bL
    H8 = 0x5be0cd19137e2179L
    }

    public func copy(): Memoable {
    return SHA512Digest(this)
    }

    public func getEncodedState(): Array<Int8> {
    let encoded: Array<Int8> = Array<Int8>(getEncodedStateSize() + 1)
    super.populateState(encoded)
    encoded[encoded.size - 1] = (byte)purpose.ordinal()
    return encoded
    }

    public func cryptoServiceProperties(): CryptoServiceProperties {
    return Utils.getDefaultProperties(this, 256, purpose)
    }

}