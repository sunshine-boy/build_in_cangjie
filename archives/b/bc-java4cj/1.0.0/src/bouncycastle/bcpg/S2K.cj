// S2K.cj — 自动翻译
// 源: org.bouncycastle.bcpg.S2K
// 模块: bouncycastle::bcpg

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::util::Integers
use std::io
use std::security

class S2K {

    static public func simpleS2K(algorithm: Int64): S2K {
    return S2K(algorithm)
    }

    static public func saltedS2K(algorithm: Int64, salt: Array<Int8>): S2K {
    return S2K(algorithm, salt)
    }

    static public func saltedAndIteratedS2K(algorithm: Int64, salt: Array<Int8>, iterationCount: Int64): S2K {
    return S2K(algorithm, salt, iterationCount)
    }

    static public func argon2S2K(parameters: Argon2Params): S2K {
    return S2K(parameters)
    }

    static public func gnuDummyS2K(parameters: GNUDummyParams): S2K {
    return S2K(parameters)
    }

    public func getType(): Int64 {
    return type
    }

    public func getHashAlgorithm(): Int64 {
    return algorithm
    }

    public func getIV(): Array<Int8> {
    return iv
    }

    public func getIterationCount(): Int64 {
    if (itCount >= 256) {
        return itCount
    }
    return (16 + (itCount & 15)) << ((itCount >> 4) + EXPBIAS)
    }

    public func getPasses(): Int64 {
    return passes
    }

    public func getProtectionMode(): Int64 {
    return protectionMode
    }

    public func getParallelism(): Int64 {
    return parallelism
    }

    public func getMemorySizeExponent(): Int64 {
    return memorySizeExponent
    }

    public func encode(out: BCPGOutputStream) {
    match (type)        {
        case SIMPLE:
            out.write(type);
            out.write(algorithm);
            break;

        case SALTED:
            out.write(type);
            out.write(algorithm);
            out.write(iv);
            break;

        case SALTED_AND_ITERATED:
            out.write(type);
            out.write(algorithm);
            out.write(iv);
            writeOneOctetOrThrow(out, itCount, "Iteration count");
            break;

        case ARGON_2:
            out.write(type);
            out.write(iv);
            writeOneOctetOrThrow(out, passes, "Passes");
            writeOneOctetOrThrow(out, parallelism, "Parallelism");
            writeOneOctetOrThrow(out, memorySizeExponent, "Memory size exponent");
            break;

        case GNU_DUMMY_S2K:
            out.write(type);
            out.write(algorithm);
            out.write('G');
            out.write('N');
            out.write('U');
            out.write(protectionMode);
            break;

        default:
            throw new IllegalStateException("Unknown S2K type " + type) {
    }
    }

    public func writeOneOctetOrThrow(out: BCPGOutputStream, val: Int64, valName: String) {
    if (val >= 256)        {
            throw new IllegalStateException(valName + " not encodable") {
    }
    out.write(val)
    }

    static public func universallyRecommendedParameters(): Argon2Params {
    return new Argon2Params(1, 4, 21, Random())
    }

    static public func memoryConstrainedParameters(): Argon2Params {
    return new Argon2Params(3, 4, 16, Random())
    }

    static public func mineSalt(secureRandom: SecureRandom): Array<Int8> {
    let salt: Array<Int8> = Array<Int8>(16)
    secureRandom.nextBytes(salt)
    return salt
    }

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getMemSizeExp(): Int64 {
    return memSizeExp
    }

    static public func noPrivateKey(): GNUDummyParams {
    return GNUDummyParams(GNU_PROTECTION_MODE_NO_PRIVATE_KEY)
    }

    static public func divertToCard(): GNUDummyParams {
    return GNUDummyParams(GNU_PROTECTION_MODE_DIVERT_TO_CARD)
    }

}