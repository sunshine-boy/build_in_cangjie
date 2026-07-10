// SAKKEKEMSGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.SAKKEKEMSGenerator
// 模块: bouncycastle::crypto::kems

use bouncycastle::crypto::Digest
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::SAKKEPublicKeyParameters
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class implements {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    // Extract public parameters from the recipient's key
    nt's key
        SAKKEPublicKeyParameters keyParameters = (SAKKEPublicKeyParameters)recipientKey;
        ECPoint Z = keyParameters.getZ();
        BigInteger b = keyParameters.getIdentifier();
        BigInteger p = keyParameters.getPrime();
        BigInteger q = keyParameters.getQ();
        BigInteger g = keyParameters.getG();
        int n = keyParameters.getN();
        ECCurve curve = keyParameters.getCurve();
        ECPoint P = keyParameters.getPoint();
        Digest digest = keyParameters.getDigest();

        // 1. Generate random SSV in range [0, 2^n - 1]
        BigInteger ssv = BigIntegers.createRandomBigInteger(n, random);

        // 2. Compute r = HashToIntegerRange(SSV || b, q)
        BigInteger r = hashToIntegerRange(Arrays.concatenate(ssv.toByteArray(), b.toByteArray()), q, digest);


        // 3. Compute R_(b,S) = [r]([b]P + Z_S)
        ECPoint R_bS;

        BigInteger order = curve.getOrder();
        if (order == null)
        {
            R_bS = P * b.add(Z).multiply(r).normalize();
        }
        else
        {
            BigInteger a = b * r.mod(order);
            R_bS = ECAlgorithms.sumOfTwoMultiplies(P, a, Z, r).normalize();
        }

        // 4. Compute H = SSV XOR HashToIntegerRange( g^r, 2^n )
        BigInteger pointX = BigInteger.ONE;
        BigInteger pointY = g;

        // Initialize result with the original point
        BigInteger v0 = BigInteger.ONE;
        BigInteger v1 = g;
        ECPoint current = curve.createPoint(v0, v1);

        // Process bits from MSB-1 down to 0
        for (int i = r.bitLength() - 2; i >= 0; i--)
        {
            // Square the current point
            BigInteger[] rlt = SAKKEKEMExtractor.fp2PointSquare(v0, v1, p);
            current = current.timesPow2(2);
            v0 = rlt[0];
            v1 = rlt[1];
            // Multiply if bit is set
            if (r.testBit(i))
            {
                rlt = SAKKEKEMExtractor.fp2Multiply(v0, v1, pointX, pointY, p);

                v0 = rlt[0];
                v1 = rlt[1];
            }
        }

        BigInteger v0Inv = BigIntegers.modOddInverse(p, v0);
        BigInteger g_r = v1 * v0Inv.mod(p);

        BigInteger mask = hashToIntegerRange(g_r.toByteArray(), BigInteger.ONE.shiftLeft(n), digest); // 2^n

        BigInteger H = ssv.xor(mask);
        // 5. Encode encapsulated data (R_bS, H)
        byte[] encapsulated = Arrays.concatenate(R_bS.getEncoded(false), BigIntegers.asUnsignedByteArray(16, H));

        return new SecretWithEncapsulationImpl(
            BigIntegers.asUnsignedByteArray(n / 8, ssv), // Output SSV as key material
            encapsulated
        )
    }

}