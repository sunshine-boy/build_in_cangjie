// AEADUtils.cj — 自动翻译
// 源: org.bouncycastle.bcpg.AEADUtils
// 模块: bouncycastle::bcpg

class AEADUtils {

    static public func getIVLength(aeadAlgorithmTag: Int64): Int64 {
    match (aeadAlgorithmTag)        {
        case EAX:
            return 16;
        case OCB:
            return 15;
        case GCM:
            return 12;
        default:
            throw new IllegalArgumentException("Invalid AEAD algorithm tag: " + aeadAlgorithmTag) {
    }
    }

    static public func getAuthTagLength(aeadAlgorithmTag: Int64): Int64 {
    match (aeadAlgorithmTag)        {
        case EAX:
        case OCB:
        case GCM:
            return 16;
        default:
            throw new IllegalArgumentException("Invalid AEAD algorithm tag: " + aeadAlgorithmTag) {
    }
    }

}