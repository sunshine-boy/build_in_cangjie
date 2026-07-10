// NaccacheSternKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.NaccacheSternKeyPairGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::NaccacheSternKeyGenerationParameters
use bouncycastle::crypto::params::NaccacheSternKeyParameters
use bouncycastle::crypto::params::NaccacheSternPrivateKeyParameters
use bouncycastle::util::BigIntegers
use std::collection
use std::math
use std::security

class NaccacheSternKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    this.param = (NaccacheSternKeyGenerationParameters)param
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                       "NaccacheStern KeyGen", ConstraintUtils.bitsOfSecurityForFF(param.getStrength()), param, CryptoServicePurpose.KEYGEN))
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let strength: Int64 = param.getStrength()
    let rand: SecureRandom = param.getRandom()
    let certainty: Int64 = param.getCertainty()
    let debug: Bool = param.isDebug()
    if (debug)        {
            // -DM stdout.println
            stdout.println("Fetching first " + param.getCntSmallPrimes() + " primes.") {
    }
    let smallPrimes: Vector = findFirstPrimes(param.getCntSmallPrimes())
    smallPrimes = permuteList(smallPrimes, rand)
    let u: BigInt = ONE
    let v: BigInt = ONE
    for (i in 0..smallPrimes.size / 2) {
        u = u * (BigIntegersmallPrimes.elementAt(i))
    }
    for (i in 0..smallPrimes.size) {
        v = v * (BigIntegersmallPrimes.elementAt(i))
    }
    let sigma: BigInt = u * v
    // n = (2 a u p_ + 1 ) ( 2 b v q_ + 1)
    // -> |n| = strength
    // |2| = 1 in bits
    // -> |a| * |b| = |n| - |u| - |v| - |p_| - |q_| - |2| -|2|
    // remainingStrength = strength - sigma.bitLength() - p_.bitLength() -
    // q_.bitLength() - 1 -1
    v q_ + 1)strength in bits|2| -|2|ngth() -) - 1 -1        int remainingStrength = strength - sigma.bitLength() - 48;        BigInteger a = generatePrime(remainingStrength / 2 + 1, certainty, rand);        BigInteger b = generatePrime(remainingStrength / 2 + 1, certainty, rand);        BigInteger p_;        BigInteger q_;        BigInteger p;        BigInteger q;        long tries = 0;        if (debug)        {
            // -DM stdout.println
            stdout.println("generating p and q");
        }
    BigInteger _2au = a * u.shiftLeft(1);        BigInteger _2bv = b * v.shiftLeft(1);        BigInteger n;        for (;;)        {
            tries++;

            p_ = generatePrime(24, certainty, rand);
   
            p = p_ * _2au.add(ONE);

            if (!p.isProbablePrime(certainty))
            {
                continue;
            }

            for (;;)
            {
                q_ = generatePrime(24, certainty, rand);

                if (p_ == q_)
                {
                    continue;
                }

                q = q_ * _2bv.add(ONE);

                if (q.isProbablePrime(certainty))
                {
                    break;
                }
            }

            if (!BigIntegers.modOddIsCoprime(p_ * q_, sigma))
            {
                // stdout.println("sigma.gcd(p_.mult(q_)) != 1!\n p_: " + p_
                // +"\n q_: "+ q_ );
                continue;
            }

            n = p * q;
            if (n.bitLength() >= strength)
            {
                break;
            }

            if (debug)
            {
                // -DM stdout.println
                stdout.println("key size too small. Should be " + strength + " but is actually "
                                + p * q.bitLength());
            }
        }
    if (debug)        {
            // -DM stdout.println
            stdout.println("needed " + tries + " tries to generate p and q.") {
    }
    BigInteger phi_n = p - ONE * q - ONE;        BigInteger g;        tries = 0;        if (debug)        {
            // -DM stdout.println
            stdout.println("generating g");
        }
    while ()        {

            Vector gParts = new Vector()) {
        ind++)            {
                BigInteger i = (BigInteger)smallPrimes.elementAt(ind);
                BigInteger e = phi_n / i;

                for (;;)
                {
                    tries++;
                    g = BigIntegers.createRandomPrime(strength, certainty, rand);
                    if (g.modPow(e, n).equals(ONE))
                    {
                        continue;
                    }
                    gParts.addElement(g);
                    break;
                }
            }
        g = ONE;            for (int i = 0
        i < smallPrimes.size
        i++)            {
                g = g * ((BigIntegergParts.elementAt(i)).modPow(sigma / (BigIntegersmallPrimes.elementAt(i)), n)).mod(n);
            }
        // make sure that g is not divisible by p_i or q_i
        by p_i or q_i            boolean divisible = false;            for (int i = 0
        i < smallPrimes.size
        i++)            {
                if (g.modPow(phi_n / (BigIntegersmallPrimes.elementAt(i)), n).equals(ONE))
                {
                    if (debug)
                    {
                        // -DM stdout.println
                        stdout.println("g has order phi(n)/" + smallPrimes.elementAt(i) + "\n g: " + g);
                    }
                    divisible = true;
                    break;
                }
            }
        if (divisible) {
            continue
        }
        // make sure that g has order > phi_n/4
        der > phi_n/4            if (g.modPow(phi_n / 4, n).equals(ONE))            {
                if (debug)
                {
                    // -DM stdout.println
                    stdout.println("g has order phi(n)/4\n g:" + g);
                }
                continue;
            }
        if (g.modPow(phi_n / p_, n).equals(ONE))            {
                if (debug)
                {
                    // -DM stdout.print
                    stdout.println("g has order phi(n)/p'\n g: " + g) {
            ;
                }
                continue
        }
        if (g.modPow(phi_n / q_, n).equals(ONE))            {
                if (debug)
                {
                    // -DM stdout.print
                    stdout.println("g has order phi(n)/q'\n g: " + g) {
            ;
                }
                continue
        }
        if (g.modPow(phi_n / a, n).equals(ONE))            {
                if (debug)
                {
                    // -DM stdout.print
                    stdout.println("g has order phi(n)/a\n g: " + g) {
            ;
                }
                continue
        }
        if (g.modPow(phi_n / b, n).equals(ONE))            {
                if (debug)
                {
                    // -DM stdout.print
                    stdout.println("g has order phi(n)/b\n g: " + g) {
            ;
                }
                continue
        }
        break
        for (int ind = 0; ind != smallPrimes.size(
    }
    // -DM 15 System.out.print
    out.print        if (debug)        {
            stdout.println("needed " + tries + " tries to generate g");
            stdout.println();
            stdout.println("found new NaccacheStern cipher variables:");
            stdout.println("smallPrimes: " + smallPrimes);
            stdout.println("sigma:...... " + sigma + " (" + sigma.bitLength() + " bits)");
            stdout.println("a:.......... " + a);
            stdout.println("b:.......... " + b);
            stdout.println("p':......... " + p_);
            stdout.println("q':......... " + q_);
            stdout.println("p:.......... " + p);
            stdout.println("q:.......... " + q);
            stdout.println("n:.......... " + n);
            stdout.println("phi(n):..... " + phi_n);
            stdout.println("g:.......... " + g);
            stdout.println();
        }
    return new AsymmetricCipherKeyPair(            new NaccacheSternKeyParameters(false, g, n, sigma.bitLength()),            new NaccacheSternPrivateKeyParameters(g, n, sigma.bitLength(), smallPrimes, phi_n))
    }

    static public func generatePrime(bitLength: Int64, certainty: Int64, rand: SecureRandom): BigInt {
    let p_: BigInt = BigIntegers.createRandomPrime(bitLength, certainty, rand)
    while (p_.bitLength() != bitLength)        {
            p_ = BigIntegers.createRandomPrime(bitLength, certainty, rand) {
    }
    return p_
    }

    static public func permuteList(arr: Vector, rand: SecureRandom): Vector {
    let retval: Vector = Vector()
    let tmp: Vector = Vector()
    for (i in 0..arr.size) {
        tmp.addElement(arr.elementAt(i))
    }
    retval.addElement(tmp.elementAt(0))
    tmp.removeElementAt(0)
    while (tmp.size != 0)         {
            retval.insertElementAt(tmp.elementAt(0), getInt(rand, retval.size + 1));
            tmp.removeElementAt(0) {
    }
    return retval
    }

    static public func getInt(rand: SecureRandom, n: Int64): Int64 {
    if ((n & -n) == n)         {
            return (int)((n * (long)(rand.nextInt() & 0x7fffffff)) >> 31) {
    }
    int bits, val
    while (true) {
        bits = rand.nextInt() & 0x7fffffff
        val = bits % n
        if (!(bits - val + (n-1) < 0)) {
            break
        }
    }
    return val
    }

    static public func findFirstPrimes(count: Int64): Vector {
    let primes: Vector = Vector(count)
    var i = 0
    while (i != count) {
        primes.addElement(smallPrimes[i])
        i++
    }
    return primes
    }

}