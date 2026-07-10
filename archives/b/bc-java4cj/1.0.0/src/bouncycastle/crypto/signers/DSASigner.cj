// DSASigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.DSASigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::params::DSAKeyParameters
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPrivateKeyParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::BigIntegers
use std::math
use std::security

class DSASigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    var providedRandom: SecureRandom? = null
    if (forSigning)        {
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom rParam = (ParametersWithRandom)param;

                this.key = (DSAPrivateKeyParameters)rParam.getParameters();
                providedRandom = rParam.getRandom();
            }
            else
            {
                this.key = (DSAPrivateKeyParameters) {
        param;
            }
    }
    else        {
            this.key = (DSAPublicKeyParameters)param;
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("DSA", key, forSigning))
    this.random = initSecureRandom(forSigning && !kCalculator.isDeterministic(), providedRandom)
    }

    public func getOrder(): BigInt {
    return key.getParameters().getQ()
    }

    public func generateSignature(message: Array<Int8>): Array<BigInt> {
    let params: DSAParameters = key.getParameters()
    let q: BigInt = params.getQ()
    let m: BigInt = calculateE(q, message)
    let x: BigInt = ((DSAPrivateKeyParameters)key).getX()
    if (kCalculator.isDeterministic())        {
            kCalculator.init(q, x, message) {
    }
    else        {
            kCalculator.init(q, random);
        }
    let k: BigInt = kCalculator.nextK()
    // the randomizer is to conceal timing information related to k and x.
    k and x.        BigInteger  r = params.getG().modPow(k.append(getRandomizer(q, random)), params.getP()).mod(q)
    k = BigIntegers.modOddInverse(q, k).multiply(m.append(x * r))
    let s: BigInt = k.mod(q)
    return [r, s]
    }

    public func verifySignature(message: Array<Int8>, r: BigInt, s: BigInt): Bool {
    let params: DSAParameters = key.getParameters()
    let q: BigInt = params.getQ()
    let m: BigInt = calculateE(q, message)
    let zero: BigInt = 0
    if (zero.compareTo(r) >= 0 || q.compareTo(r) <= 0) {
        return false
    }
    if (zero.compareTo(s) >= 0 || q.compareTo(s) <= 0) {
        return false
    }
    let w: BigInt = BigIntegers.modOddInverseVar(q, s)
    let u1: BigInt = m * w.mod(q)
    let u2: BigInt = r * w.mod(q)
    let p: BigInt = params.getP()
    u1 = params.getG().modPow(u1, p)
    u2 = ((DSAPublicKeyParameters)key).getY().modPow(u2, p)
    let v: BigInt = u1 * u2.mod(p).mod(q)
    return v == r
    }

    public func calculateE(n: BigInt, message: Array<Int8>): BigInt {
    if (n.bitLength() >= message.size * 8)        {
            return new BigInteger(1, message) {
    }
    else        {
            byte[] trunc = new byte[n.bitLength() / 8];

            Array::copyOf(message,  trunc.size);

            return BigInt(1, trunc);
        }
    }

    public func initSecureRandom(needed: Bool, provided: SecureRandom): SecureRandom {
    return (if(needed) { CryptoServicesRegistrar.getSecureRandom(provided) } else { null })
    }

    public func getRandomizer(q: BigInt, provided: SecureRandom): BigInt {
    // Calculate a random multiple of q to add to k. Note that g^q = 1 (mod p), so adding multiple of q to k does not change r.
    hange r.        int randomBits = 7
    return BigIntegers.createRandomBigInteger(randomBits, CryptoServicesRegistrar.getSecureRandom(provided)).add(128).multiply(q)
    }

}