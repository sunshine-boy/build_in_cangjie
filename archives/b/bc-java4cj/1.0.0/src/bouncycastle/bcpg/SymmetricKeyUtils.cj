// SymmetricKeyUtils.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SymmetricKeyUtils
// 模块: bouncycastle::bcpg

class SymmetricKeyUtils {

    static public func getKeyLengthInBits(algorithm: Int64): Int64 {
    match (algorithm)        {
        case NULL:
            throw new IllegalArgumentException("NULL is no encryption algorithm.");
        case DES:
            return 64;
        case IDEA:
        case CAST5:
        case BLOWFISH:
        case SAFER:
        case AES_128:
        case CAMELLIA_128:
            return 128;

        case TRIPLE_DES:
        case AES_192:
        case CAMELLIA_192:
            return 192;

        case AES_256:
        case TWOFISH:
        case CAMELLIA_256:
            return 256;
        default:
            throw new IllegalArgumentException("unknown symmetric algorithm: " + algorithm) {
    }
    }

    static public func getKeyLengthInOctets(algorithm: Int64): Int64 {
    return (getKeyLengthInBits(algorithm) + 7) / 8
    }

}