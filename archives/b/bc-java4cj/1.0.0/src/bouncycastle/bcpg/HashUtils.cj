// HashUtils.cj — 自动翻译
// 源: org.bouncycastle.bcpg.HashUtils
// 模块: bouncycastle::bcpg

class HashUtils {

    static public func getV6SignatureSaltSizeInBytes(hashAlgorithm: Int64): Int64 {
    match (hashAlgorithm)        {
            case HashAlgorithmTags.SHA256:
            case HashAlgorithmTags.SHA224:
            case HashAlgorithmTags.SHA3_256:
            case HashAlgorithmTags.SHA3_256_OLD:
                return 16;
            case HashAlgorithmTags.SHA384:
                return 24;
            case HashAlgorithmTags.SHA512:
            case HashAlgorithmTags.SHA3_512:
            case HashAlgorithmTags.SHA3_512_OLD:
                return 32;
            default:
                throw new IllegalArgumentException("Salt size not specified for Hash Algorithm with ID " + hashAlgorithm) {
    }
    }

    public func saltSizeMatchesSpec(hashAlgorithm: Int64, saltSize: Int64): Bool {
    try        {
            return saltSize == getV6SignatureSaltSizeInBytes(hashAlgorithm);
        }
    catch (IllegalArgumentException e) // Unknown algorithm or salt size is not specified for the hash algo        {
            return false;
        }
    }

}