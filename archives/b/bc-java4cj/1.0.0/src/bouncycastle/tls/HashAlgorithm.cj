// HashAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.tls.HashAlgorithm
// 模块: bouncycastle::tls

class HashAlgorithm {

    static public func getName(hashAlgorithm: Int16): String {
    match (hashAlgorithm) {
        case none =>
        return "none"
        case md5 =>
        return "md5"
        case sha1 =>
        return "sha1"
        case sha224 =>
        return "sha224"
        case sha256 =>
        return "sha256"
        case sha384 =>
        return "sha384"
        case sha512 =>
        return "sha512"
        case Intrinsic =>
        return "Intrinsic"
    }
    }

    static public func getOutputSize(hashAlgorithm: Int16): Int64 {
    match (hashAlgorithm) {
        case md5 =>
        return 16
        case sha1 =>
        return 20
        case sha224 =>
        return 28
        case sha256 =>
        return 32
        case sha384 =>
        return 48
        case sha512 =>
        return 64
    }
    }

    static public func getText(hashAlgorithm: Int16): String {
    return getName(hashAlgorithm) + "(" + hashAlgorithm + ")"
    }

    static public func isPrivate(hashAlgorithm: Int16): Bool {
    return 224 <= hashAlgorithm && hashAlgorithm <= 255
    }

    static public func isRecognized(hashAlgorithm: Int16): Bool {
    match (hashAlgorithm) {
        case md5 =>
        case sha1 =>
        case sha224 =>
        case sha256 =>
        case sha384 =>
        case sha512 =>
        case Intrinsic =>
        return true
    }
    }

}