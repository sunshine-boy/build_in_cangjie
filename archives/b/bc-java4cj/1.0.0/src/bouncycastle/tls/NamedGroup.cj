// NamedGroup.cj — 自动翻译
// 源: org.bouncycastle.tls.NamedGroup
// 模块: bouncycastle::tls

class NamedGroup {

    static public func canBeNegotiated(namedGroup: Int64, version: ProtocolVersion): Bool {
    match (namedGroup) {
        case secp256r1 =>
        case secp384r1 =>
        case secp521r1 =>
        case x25519 =>
        case x448 =>
        return true
    }
    if (refersToASpecificFiniteField(namedGroup)) {
        return true
    }
    let isTLSv13: Bool = TlsUtils.isTLSv13(version)
    // NOTE: Version-independent curves checked above
    ked above        if (refersToASpecificCurve(namedGroup))        {
            switch (namedGroup)
            {
            case brainpoolP256r1tls13:
            case brainpoolP384r1tls13:
            case brainpoolP512r1tls13:
            case curveSM2:
                return isTLSv13;
            default:
                return !isTLSv13;
            }
        }
    if (refersToASpecificHybrid(namedGroup) || refersToASpecificKem(namedGroup)) {
        return isTLSv13
    }
    if (namedGroup >= arbitrary_explicit_prime_curves && namedGroup <= arbitrary_explicit_char2_curves) {
        return !isTLSv13
    }
    return isPrivate(namedGroup)
    }

    static public func getCurveBits(namedGroup: Int64): Int64 {
    match (namedGroup) {
        case secp160k1 =>
        case secp160r1 =>
        case secp160r2 =>
        return 160
        case sect163k1 =>
        case sect163r1 =>
        case sect163r2 =>
        return 163
        case secp192k1 =>
        case secp192r1 =>
        return 192
        case sect193r1 =>
        case sect193r2 =>
        return 193
        case secp224k1 =>
        case secp224r1 =>
        return 224
        case sect233k1 =>
        case sect233r1 =>
        return 233
        case sect239k1 =>
        return 239
        case x25519 =>
        return 252
        case brainpoolP256r1 =>
        case brainpoolP256r1tls13 =>
        case curveSM2 =>
        case GC256A =>
        case GC256B =>
        case GC256C =>
        case GC256D =>
        case secp256k1 =>
        case secp256r1 =>
        return 256
        case sect283k1 =>
        case sect283r1 =>
        return 283
        case brainpoolP384r1 =>
        case brainpoolP384r1tls13 =>
        case secp384r1 =>
        return 384
        case sect409k1 =>
        case sect409r1 =>
        return 409
        case x448 =>
        return 446
        case brainpoolP512r1 =>
        case brainpoolP512r1tls13 =>
        case GC512A =>
        case GC512B =>
        case GC512C =>
        return 512
        case secp521r1 =>
        return 521
        case sect571k1 =>
        case sect571r1 =>
        return 571
    }
    }

    static public func getCurveName(namedGroup: Int64): String {
    if (refersToASpecificCurve(namedGroup)) {
        return CURVE_NAMES[namedGroup - sect163k1]
    }
    return null
    }

    static public func getFiniteFieldBits(namedGroup: Int64): Int64 {
    match (namedGroup) {
        case ffdhe2048 =>
        return 2048
        case ffdhe3072 =>
        return 3072
        case ffdhe4096 =>
        return 4096
        case ffdhe6144 =>
        return 6144
        case ffdhe8192 =>
        return 8192
    }
    }

    static public func getFiniteFieldName(namedGroup: Int64): String {
    if (refersToASpecificFiniteField(namedGroup)) {
        return FINITE_FIELD_NAMES[namedGroup - ffdhe2048]
    }
    return null
    }

    static public func getHybridFirst(namedGroup: Int64): Int64 {
    match (namedGroup) {
        case SecP256r1MLKEM768 =>
        return secp256r1
        case X25519MLKEM768 =>
        return MLKEM768
        case SecP384r1MLKEM1024 =>
        return secp384r1
        case curveSM2MLKEM768 =>
        return curveSM2
    }
    }

    static public func getHybridSecond(namedGroup: Int64): Int64 {
    match (namedGroup) {
        case SecP256r1MLKEM768 =>
        return MLKEM768
        case X25519MLKEM768 =>
        return x25519
        case SecP384r1MLKEM1024 =>
        return MLKEM1024
        case curveSM2MLKEM768 =>
        return MLKEM768
    }
    }

    static public func getKemName(namedGroup: Int64): String {
    match (namedGroup) {
        case OQS_mlkem512 =>
        case MLKEM512 =>
        return "ML-KEM-512"
        case OQS_mlkem768 =>
        case MLKEM768 =>
        return "ML-KEM-768"
        case OQS_mlkem1024 =>
        case MLKEM1024 =>
        return "ML-KEM-1024"
    }
    }

    static public func getMaximumChar2CurveBits(): Int64 {
    return 571
    }

    static public func getMaximumCurveBits(): Int64 {
    return 571
    }

    static public func getMaximumFiniteFieldBits(): Int64 {
    return 8192
    }

    static public func getMaximumPrimeCurveBits(): Int64 {
    return 521
    }

    static public func getName(namedGroup: Int64): String {
    if (isPrivate(namedGroup)) {
        return "PRIVATE"
    }
    match (namedGroup) {
        case x25519 =>
        return "x25519"
        case x448 =>
        return "x448"
        case brainpoolP256r1tls13 =>
        return "brainpoolP256r1tls13"
        case brainpoolP384r1tls13 =>
        return "brainpoolP384r1tls13"
        case brainpoolP512r1tls13 =>
        return "brainpoolP512r1tls13"
        case GC256A =>
        return "GC256A"
        case GC256B =>
        return "GC256B"
        case GC256C =>
        return "GC256C"
        case GC256D =>
        return "GC256D"
        case GC512A =>
        return "GC512A"
        case GC512B =>
        return "GC512B"
        case GC512C =>
        return "GC512C"
        case curveSM2 =>
        return "curveSM2"
        case OQS_mlkem512 =>
        return "OQS_mlkem512"
        case OQS_mlkem768 =>
        return "OQS_mlkem768"
        case OQS_mlkem1024 =>
        return "OQS_mlkem1024"
        case MLKEM512 =>
        return "MLKEM512"
        case MLKEM768 =>
        return "MLKEM768"
        case MLKEM1024 =>
        return "MLKEM1024"
        case SecP256r1MLKEM768 =>
        return "SecP256r1MLKEM768"
        case X25519MLKEM768 =>
        return "X25519MLKEM768"
        case SecP384r1MLKEM1024 =>
        return "SecP384r1MLKEM1024"
        case curveSM2MLKEM768 =>
        return "curveSM2MLKEM768"
        case arbitrary_explicit_prime_curves =>
        return "arbitrary_explicit_prime_curves"
        case arbitrary_explicit_char2_curves =>
        return "arbitrary_explicit_char2_curves"
    }
    let standardName: String = getStandardName(namedGroup)
    if (null != standardName) {
        return standardName
    }
    return "UNKNOWN"
    }

    static public func getStandardName(namedGroup: Int64): String {
    let curveName: String = getCurveName(namedGroup)
    if (null != curveName) {
        return curveName
    }
    let finiteFieldName: String = getFiniteFieldName(namedGroup)
    if (null != finiteFieldName) {
        return finiteFieldName
    }
    let kemName: String = getKemName(namedGroup)
    if (null != kemName) {
        return kemName
    }
    return null
    }

    static public func getText(namedGroup: Int64): String {
    return getName(namedGroup) + "(" + namedGroup + ")"
    }

    static public func isChar2Curve(namedGroup: Int64): Bool {
    return (namedGroup >= sect163k1 && namedGroup <= sect571r1)            || (namedGroup == arbitrary_explicit_char2_curves)
    }

    static public func isFiniteField(namedGroup: Int64): Bool {
    return (namedGroup & 0xFFFFFF00) == 0x00000100
    }

    static public func isPrimeCurve(namedGroup: Int64): Bool {
    return (namedGroup >= secp160k1 && namedGroup <= curveSM2)            || (namedGroup == arbitrary_explicit_prime_curves)
    }

    static public func isPrivate(namedGroup: Int64): Bool {
    return (namedGroup >>> 2) == 0x7F || (namedGroup >>> 8) == 0xFE
    }

    static public func isValid(namedGroup: Int64): Bool {
    return refersToASpecificGroup(namedGroup)            || isPrivate(namedGroup)            || (namedGroup >= arbitrary_explicit_prime_curves && namedGroup <= arbitrary_explicit_char2_curves)
    }

    static public func refersToAnECDHCurve(namedGroup: Int64): Bool {
    return refersToASpecificCurve(namedGroup)
    }

    static public func refersToAnECDSACurve(namedGroup: Int64): Bool {
    // * TODO[RFC 8998] Double-check whether this method is only being used to mean
         * "signature-capable" or specifically ECDSA, and consider curveSM2 behaviour
         * accordingly.
    // return refersToASpecificCurve(namedGroup)            && !refersToAnXDHCurve(namedGroup);
    }

    static public func refersToAnXDHCurve(namedGroup: Int64): Bool {
    return namedGroup >= x25519 && namedGroup <= x448
    }

    static public func refersToASpecificCurve(namedGroup: Int64): Bool {
    return namedGroup >= sect163k1 && namedGroup <= curveSM2
    }

    static public func refersToASpecificFiniteField(namedGroup: Int64): Bool {
    return namedGroup >= ffdhe2048 && namedGroup <= ffdhe8192
    }

    static public func refersToASpecificGroup(namedGroup: Int64): Bool {
    return refersToASpecificCurve(namedGroup)            || refersToASpecificFiniteField(namedGroup)            || refersToASpecificHybrid(namedGroup)            || refersToASpecificKem(namedGroup)
    }

    static public func refersToASpecificHybrid(namedGroup: Int64): Bool {
    match (namedGroup) {
        case SecP256r1MLKEM768 =>
        case X25519MLKEM768 =>
        case SecP384r1MLKEM1024 =>
        case curveSM2MLKEM768 =>
        return true
    }
    }

    static public func refersToASpecificKem(namedGroup: Int64): Bool {
    match (namedGroup) {
        case OQS_mlkem512 =>
        case OQS_mlkem768 =>
        case OQS_mlkem1024 =>
        case MLKEM512 =>
        case MLKEM768 =>
        case MLKEM1024 =>
        return true
    }
    }

}