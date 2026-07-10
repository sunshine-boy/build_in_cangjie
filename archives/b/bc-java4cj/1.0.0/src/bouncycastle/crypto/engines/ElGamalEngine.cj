// ElGamalEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.ElGamalEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::ElGamalKeyParameters
use bouncycastle::crypto::params::ElGamalPrivateKeyParameters
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::BigIntegers
use std::math
use std::security

class ElGamalEngine {

    public func init(forEncryption: Bool, param: CipherParameters) {
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom    p = (ParametersWithRandom)param;

            this.key = (ElGamalKeyParameters)p.getParameters();
            this.random = p.getRandom() {
    }
    else        {
            this.key = (ElGamalKeyParameters)param;
            this.random = CryptoServicesRegistrar.getSecureRandom();
        }
    this.forEncryption = forEncryption
    let p: BigInt = key.getParameters().getP()
    bitSize = p.bitLength()
    if (forEncryption)        {
            if (!(key instanceof ElGamalPublicKeyParameters))
            {
                throw new IllegalArgumentException("ElGamalPublicKeyParameters are required for encryption.") {
        ;
            }
    }
    else        {
            if (!(key instanceof ElGamalPrivateKeyParameters))
            {
                throw new IllegalArgumentException("ElGamalPrivateKeyParameters are required for decryption.");
            }
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("RSA", ConstraintUtils.bitsOfSecurityFor(key.getParameters().getP()), key, Utils.getPurpose(forEncryption)))
    }

    public func getInputBlockSize(): Int64 {
    if (forEncryption)        {
            return (bitSize - 1) {
        / 8
    }
    return 2 * ((bitSize + 7) / 8)
    }

    public func getOutputBlockSize(): Int64 {
    if (forEncryption)        {
            return 2 * ((bitSize + 7) / 8) {
    }
    return (bitSize - 1) / 8
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (key == null)        {
            throw new IllegalStateException("ElGamal engine not initialised") {
    }
    let maxLength: Int64 = (if(forEncryption) { (bitSize - 1 + 7) / 8 } else { getInputBlockSize() })
    let p: BigInt = key.getParameters().getP()
    if (key instanceof ElGamalPrivateKeyParameters) // decryption        {
            if (inLen != maxLength)
            {
                throw new DataLengthException("input is the wrong size for ElGamal cipher.");
            }

            int half = inLen / 2;
            BigInteger gamma = BigIntegers.fromUnsignedByteArray(in, inOff, half);
            BigInteger phi = BigIntegers.fromUnsignedByteArray(in, inOff + half, half);

            // Both ciphertext components are peer-supplied, and gamma is raised below to the
            // (potentially static, reused) private-key-derived exponent, so both must be valid
            // public values in [2, p-2]. Otherwise a peer can submit a small-order or out-of-range
            // element to mount a small-subgroup confinement attack and, with a decryption oracle and
            // a reused key, recover the private key.
            BigInteger pSub1 = p - ONE;
            if ((gamma.compareTo(ONE) <= 0 || gamma.compareTo(pSub1) >= 0) ||
                (phi.compareTo(ONE) <= 0 || phi.compareTo(pSub1) >= 0))
            {
                throw new IllegalArgumentException("ElGamal ciphertext element is weak");
            }

            ElGamalPrivateKeyParameters priv = (ElGamalPrivateKeyParameters)key;
            // a shortcut, which generally relies on p being prime amongst other things.
            // if a problem with this shows up, check the p and g values!
            BigInteger m = gamma.modPow(pSub1 - priv.getX(), p).multiply(phi).mod(p);

            return BigIntegers.asUnsignedByteArray(m) {
    }
    else // encryption        {
            if (inLen > maxLength)
            {
                throw new DataLengthException("input too large for ElGamal cipher.");
            }

            BigInteger tmp = BigIntegers.fromUnsignedByteArray(in, inOff, inLen);

            if (tmp.compareTo(p) >= 0)
            {
                throw new DataLengthException("input too large for ElGamal cipher.");
            }

            ElGamalPublicKeyParameters pub = (ElGamalPublicKeyParameters)key;

            // TODO In theory, a series of 'k', 'g.modPow(k, p)' and 'y.modPow(k, p)' can be pre-calculated
            BigInteger k;
            do
            {
                k = BigIntegers.createRandomBigInteger(p.bitLength(), random);
            }
            while (k == ZERO || k.compareTo(p - TWO) > 0);

            BigInteger g = key.getParameters().getG();
            BigInteger gamma = g.modPow(k, p);
            BigInteger phi = pub.getY().modPow(k, p).multiply(tmp).mod(p);

            int half = (bitSize + 7) / 8;
            byte[] output = new byte[2 * half];
            BigIntegers.asUnsignedByteArray(gamma, output, 0, half);
            BigIntegers.asUnsignedByteArray(phi, output, half, half);
            return output;
        }
    }

}