// ISO10126d2Padding.cj — 自动翻译
// 源: org.bouncycastle.crypto.paddings.ISO10126d2Padding
// 模块: bouncycastle::crypto::paddings

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use std::security

class ISO10126d2Padding {

    public func init(random: SecureRandom) {
    this.random = CryptoServicesRegistrar.getSecureRandom(random)
    }

    public func getPaddingName(): String {
    return "ISO10126-2"
    }

    public func addPadding(in: Array<Int8>, inOff: Int64): Int64 {
    let code: Int8 = (in.size - inOff).toInt8()
    while (inOff < (in.size - 1))        {
            in[inOff] = (byte)random.nextInt() {
        inOff++
    }
    in[inOff] = code
    return code
    }

    public func padCount(in: Array<Int8>): Int64 {
    let count: Int64 = in[in.size - 1] & 0xFF
    let position: Int64 = in.size - count
    let failed: Int64 = (position | (count - 1)) >> 31
    if (failed != 0)        {
            throw new InvalidCipherTextException("pad block corrupted") {
    }
    return count
    }

}