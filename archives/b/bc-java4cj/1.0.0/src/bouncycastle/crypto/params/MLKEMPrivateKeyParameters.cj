// MLKEMPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::kems::mlkem::MLKEMEngine
use bouncycastle::util::Arrays

class MLKEMPrivateKeyParameters {

    public func validate() {
    let engine: MLKEMEngine = MLKEMEngine.getInstance(getParameters())
    if (!engine.checkPrivateKey(getEncoded()))        {
            throw new IllegalArgumentException("'encoding' fails hash check") {
    }
    }

    public func getParametersWithFormat(format: Int64): MLKEMPrivateKeyParameters {
    return withPreferredFormat(format)
    }

    public func withPreferredFormat(format: Int64): MLKEMPrivateKeyParameters {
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
    return MLKEMPrivateKeyParameters(this, format)
    }

    public func getPreferredFormat(): Int64 {
    return prefFormat
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.concatenate(new byte[][]{s, t, rho, hpk, nonce}
    )
    }

    public func getHPK(): Array<Int8> {
    return Arrays.clone(hpk)
    }

    public func getNonce(): Array<Int8> {
    return Arrays.clone(nonce)
    }

    public func getPublicKey(): Array<Int8> {
    return MLKEMPublicKeyParameters.getEncoded(t, rho)
    }

    public func getPublicKeyParameters(): MLKEMPublicKeyParameters {
    return new MLKEMPublicKeyParameters(getParameters(), t, rho)
    }

    public func getRho(): Array<Int8> {
    return Arrays.clone(rho)
    }

    public func getS(): Array<Int8> {
    return Arrays.clone(s)
    }

    public func getT(): Array<Int8> {
    return Arrays.clone(t)
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(seed)
    }

}