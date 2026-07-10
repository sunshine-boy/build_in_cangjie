// MLDSAPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::signers::mldsa::MLDSAEngine
use bouncycastle::util::Arrays

class MLDSAPrivateKeyParameters {

    public func getParametersWithFormat(format: Int64): MLDSAPrivateKeyParameters {
    if (this.prefFormat == format) {
        return this
    }
    match (format)        {
        case BOTH:
        case SEED_ONLY:
        {
            if (this.seed == null)
            {
                throw new IllegalStateException("no seed available");
            }
            break;
        }
        case EXPANDED_KEY:
            break;
        default:
            throw new IllegalArgumentException("unknown format") {
    }
    return MLDSAPrivateKeyParameters(this, format)
    }

    public func getPreferredFormat(): Int64 {
    return prefFormat
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(new byte[][]{rho, k, tr, s1, s2, t0}
    )
    }

    public func getK(): Array<Int8> {
    return Arrays.clone(k)
    }

    public func getPrivateKey(): Array<Int8> {
    return getEncoded()
    }

    public func getPublicKey(): Array<Int8> {
    return MLDSAPublicKeyParameters.getEncoded(rho, t1)
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

    public func getPublicKeyParameters(): MLDSAPublicKeyParameters {
    if (this.t1 == null) {
        return null
    }
    return new MLDSAPublicKeyParameters(getParameters(), rho, t1)
    }

    public func getRho(): Array<Int8> {
    return Arrays.clone(rho)
    }

    public func getS1(): Array<Int8> {
    return Arrays.clone(s1)
    }

    public func getS2(): Array<Int8> {
    return Arrays.clone(s2)
    }

    public func getT0(): Array<Int8> {
    return Arrays.clone(t0)
    }

    public func getT1(): Array<Int8> {
    return Arrays.clone(t1)
    }

    public func getTr(): Array<Int8> {
    return Arrays.clone(tr)
    }

}