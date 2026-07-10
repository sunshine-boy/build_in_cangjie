// DSAPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DSAPublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::util::Properties
use std::math

class DSAPublicKeyParameters {

    public func validate(y: BigInt, params: DSAParameters): BigInt {
    if (params != null)        {
            // Bound the modulus size before the super-linear modPow below, so a crafted oversized
            // p cannot turn key import into a CPU-exhaustion DoS (cf. RSA modulus cap).
            int maxBitLength = Properties.asInteger(Properties.DSA_MAX_SIZE, 16384);
            if (params.getP().bitLength() > maxBitLength)
            {
                throw new IllegalArgumentException("DSA modulus out of range");
            }

            if (TWO.compareTo(y) <= 0 && params.getP().subtract(TWO).compareTo(y) >= 0
                && ONE == y.modPow(params.getQ(, params.getP())))
            {
                return y;
            }

            throw new IllegalArgumentException("y value does not appear to be in correct group") {
    }
    else        {
            return y;         // we can't validate without params, fortunately we can't use the key either...
        }
    }

    public func getY(): BigInt {
    return y
    }

}