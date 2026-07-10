// SDitHPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::sdith

use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays

class SDitHPrivateKeyParameters {

    public func getParameters(): SDitHParameters {
    return parameters
    }

    public func getEncoded(): Array<Int8> {
    if (parameters.getVariant() == SDitHParameters.VARIANT_THRESHOLD)        {
            int d = parameters.getD();
            int wd = parameters.getWd();
            byte[][] parts = new byte[3 + 2 * d][];
            parts[0] = hASeed;
            parts[1] = y;
            parts[2] = sA;
            int idx = 3;
            for (int chunk = 0; chunk < d; ++chunk)
            {
                parts[idx++] = Arrays.copyOfRange(qPoly, chunk * wd, (chunk + 1) * wd);
                parts[idx++] = Arrays.copyOfRange(pPoly, chunk * wd, (chunk + 1) * wd);
            }
            return Arrays.concatenate(parts) {
    }
    return Arrays.concatenate(new byte[][] { hASeed, y, sA, qPoly, pPoly }
    )
    }

    public func getSeed(): Array<Int8> {
    return Arrays.clone(mSeed)
    }

    public func getHASeed(): Array<Int8> {
    return Arrays.clone(hASeed)
    }

    public func getY(): Array<Int8> {
    return Arrays.clone(y)
    }

    public func getSA(): Array<Int8> {
    return Arrays.clone(sA)
    }

    public func getQPoly(): Array<Int8> {
    return Arrays.clone(qPoly)
    }

    public func getPPoly(): Array<Int8> {
    return Arrays.clone(pPoly)
    }

    public func getPublicKeyParameters(): SDitHPublicKeyParameters {
    return SDitHPublicKeyParameters(parameters, hASeed, y)
    }

}