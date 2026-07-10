// SAKKEKEMExtractor.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.SAKKEKEMExtractor
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::Digest
use bouncycastle::crypto::EncapsulatedSecretExtractor
use bouncycastle::crypto::params::SAKKEPrivateKeyParameters
use bouncycastle::crypto::params::SAKKEPublicKeyParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math

class extracts {

    public func extractSecret(encapsulation: Array<Int8>): Array<Int8> {
    // Step 1: Parse Encapsulated Data (R_bS, H)
    // Step 2: Compute w = <R_bS, K_bS> using pairing
    // Step 3: Compute SSV = H XOR HashToIntegerRange(w, 2^n)
    // Step 4: Compute r = HashToIntegerRange(SSV || b)
    // Step 5: Validate R_bS
    R_bS, H)        ECPoint R_bS = curve.decodePoint(Arrays.copyOfRange(encapsulation, 0, 257));        BigInteger H = BigIntegers.fromUnsignedByteArray(encapsulation, 257, 16);g pairing        BigInteger w = computePairing(R_bS, K_bs, p, q);e(w, 2^n)        BigInteger twoToN = BigInteger.ONE.shiftLeft(n);        BigInteger mask = SAKKEKEMSGenerator.hashToIntegerRange(w.toByteArray(), twoToN, digest);        BigInteger ssv = H.xor(mask).mod(p);SSV || b)        BigInteger b = identifier;        BigInteger r = SAKKEKEMSGenerator.hashToIntegerRange(Arrays.concatenate(ssv.toByteArray(), b.toByteArray()), q, digest);date R_bS        ECPoint Test;        BigInteger order = curve.getOrder();        if (order == null)        {
            Test = P * b.add(Z_S).multiply(r);
        }
    else        {
            BigInteger a = b * r.mod(order);
            Test = ECAlgorithms.sumOfTwoMultiplies(P, a, Z_S, r);
        }
    Test = Test - R_bS;        if (!Test.isInfinity())        {
            throw new IllegalStateException("Validation of R_bS failed");
        }
    return BigIntegers.asUnsignedByteArray(n / 8, ssv)
    }

    public func getEncapsulationLength(): Int64 {
    return 273
    //257 (length of ECPoint) + 16 (length of Hash)
    }

}