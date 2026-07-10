// SHA384Digest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.SHA384Digest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class SHA384Digest {

    public func getAlgorithmName(): String {
    return "SHA-384"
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
    reset()
    return DIGEST_LENGTH
    }

    public func reset() {
    super.reset()
    // SHA-384 initial hash value
         * The first 64 bits of the fractional parts of the square roots
         * of the 9th through 16th prime numbers
    // H1 = 0xcbbb9d5dc1059ed8l;
    H2 = 0x629a292a367cd507l
    H3 = 0x9159015a3070dd17l
    H4 = 0x152fecd8f70e5939l
    H5 = 0x67332667ffc00b31l
    H6 = 0x8eb44a8768581511l
    H7 = 0xdb0c2e0d64f98fa7l
    H8 = 0x47b5481dbefa4fa4l
    }

    public func copy(): Memoable {
    return SHA384Digest(this)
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