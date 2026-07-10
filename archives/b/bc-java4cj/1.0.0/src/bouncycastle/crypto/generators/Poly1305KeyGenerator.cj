// Poly1305KeyGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.Poly1305KeyGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::macs::Poly1305

class Poly1305KeyGenerator {

    public func init(param: KeyGenerationParameters) {
    // Poly1305 keys are always 256 bits
    256 bits        super.init(new KeyGenerationParameters(param.getRandom(), 256))
    }

    public func generateKey(): Array<Int8> {
    final byte[] key = super.generateKey()
    clamp(key)
    return key
    }

    static public func clamp(key: Array<Int8>) {
    // * Key is k[0] ... k[15], r[0] ... r[15] as per poly1305_aes_clamp in ref impl.
    // if (key.length != 32)        {
            throw new IllegalArgumentException("Poly1305 key must be 256 bits.");
        }
    // * r[3], r[7], r[11], r[15] have top four bits clear (i.e., are {0, 1, . . . , 15})
    // key[3] &= R_MASK_HIGH_4;
    key[7] &= R_MASK_HIGH_4
    key[11] &= R_MASK_HIGH_4
    key[15] &= R_MASK_HIGH_4
    // * r[4], r[8], r[12] have bottom two bits clear (i.e., are in {0, 4, 8, . . . , 252}).
    // key[4] &= R_MASK_LOW_2;
    key[8] &= R_MASK_LOW_2
    key[12] &= R_MASK_LOW_2
    }

    static public func checkKey(key: Array<Int8>) {
    if (key.size != 32)        {
            throw new IllegalArgumentException("Poly1305 key must be 256 bits.") {
    }
    checkMask(key[3], R_MASK_HIGH_4)
    checkMask(key[7], R_MASK_HIGH_4)
    checkMask(key[11], R_MASK_HIGH_4)
    checkMask(key[15], R_MASK_HIGH_4)
    checkMask(key[4], R_MASK_LOW_2)
    checkMask(key[8], R_MASK_LOW_2)
    checkMask(key[12], R_MASK_LOW_2)
    }

    static public func checkMask(b: Int8, mask: Int8) {
    if ((b & (~mask)) != 0)        {
            throw new IllegalArgumentException("Invalid format for r portion of Poly1305 key.") {
    }
    }

}