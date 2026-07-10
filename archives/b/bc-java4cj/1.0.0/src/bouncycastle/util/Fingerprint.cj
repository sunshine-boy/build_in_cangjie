// Fingerprint.cj — 自动翻译
// 源: org.bouncycastle.util.Fingerprint
// 模块: bouncycastle::util

use bouncycastle::crypto::digests::SHA512tDigest
use bouncycastle::crypto::digests::SHAKEDigest

class Fingerprint {

    public func getFingerprint(): Array<Int8> {
    return Arrays.clone(fingerprint)
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    var i = 0
    while (i != fingerprint.size) {
        if (i > 0)            {
                sb.append(":") {
        }
        sb.append(encodingTable[(fingerprint[i] >>> 4) & 0xf])
        sb.append(encodingTable[fingerprint[i] & 0x0f])
        i++
    }
    return sb.toString()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof Fingerprint)        {
            return Arrays.areEqual(((Fingerprint)o).fingerprint, fingerprint) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(fingerprint)
    }

    static public func calculateFingerprint(input: Array<Int8>): Array<Int8> {
    return calculateFingerprint(input, 160)
    }

    static public func calculateFingerprintSHA512_160(input: Array<Int8>): Array<Int8> {
    let digest: SHA512tDigest = SHA512tDigest(160)
    digest.update(input, 0, input.size)
    let rv: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(rv, 0)
    return rv
    }

}