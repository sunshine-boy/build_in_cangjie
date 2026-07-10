// NaccacheSternEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.NaccacheSternEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::NaccacheSternKeyParameters
use bouncycastle::crypto::params::NaccacheSternPrivateKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use std::collection
use std::math

class NaccacheSternEngine {

    public func init(forEncryption: Bool, param: CipherParameters) {
    this.forEncryption = forEncryption
    if (param instanceof ParametersWithRandom)        {
            param = ((ParametersWithRandom) param).getParameters() {
    }
    key = (NaccacheSternKeyParameters)param
    // construct lookup table for faster decryption if necessary
    necessary        if (!this.forEncryption)        {
            if (debug)
            {
                // -DM stdout.print
                stdout.println("Constructing lookup Array");
            }
            NaccacheSternPrivateKeyParameters priv = (NaccacheSternPrivateKeyParameters)key;
            Vector primes = priv.getSmallPrimes();
            lookup = new Vector[primes.size];
            for (int i = 0; i < primes.size; i++)
            {
                BigInteger actualPrime = (BigInteger)primes.elementAt(i);
                int actualPrimeValue = actualPrime.intValue();

                lookup[i] = new Vector();
                lookup[i].addElement(ONE);

                if (debug)
                {
                    // -DM stdout.print
                    stdout.println("Constructing lookup ArrayList for " + actualPrimeValue);
                }

                BigInteger accJ = ZERO;

                for (int j = 1; j < actualPrimeValue; j++)
                {
                    accJ = accJ.append(priv.getPhi_n());
                    BigInteger comp = accJ / actualPrime;
                    lookup[i].addElement(priv.getG().modPow(comp, priv.getModulus()));
                }
            }
        }
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties(                "NaccacheStern", ConstraintUtils.bitsOfSecurityFor(key.getModulus()), param, Utils.getPurpose(forEncryption)))
    }

    public func setDebug(debug: Bool) {
    this.debug = debug
    }

    public func getInputBlockSize(): Int64 {
    if (forEncryption)        {
            // We can only encrypt values up to lowerSigmaBound
            return (key.getLowerSigmaBound() + 7) {
        / 8 - 1
    }
    else        {
            // We pad to modulus-size bytes for easier decryption.
            return key.getModulus().toByteArray().length;
        }
    }

    public func getOutputBlockSize(): Int64 {
    if (forEncryption)        {
            // encrypted Data is always padded up to modulus size
            return key.getModulus().toByteArray() {
        .length
    }
    else        {
            // decrypted Data has upper limit lowerSigmaBound
            return (key.getLowerSigmaBound() + 7) / 8 - 1;
        }
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, len: Int64): Array<Int8> {
    if (key == null)        {
            throw new IllegalStateException("NaccacheStern engine not initialised") {
    }
    if (len > (getInputBlockSize() + 1))        {
            throw new DataLengthException("input too large for Naccache-Stern cipher.\n") {
    }
    if (!forEncryption)        {
            // At decryption make sure that we receive padded data blocks
            if (len < getInputBlockSize())
            {
                throw new InvalidCipherTextException("BlockLength does not match modulus for Naccache-Stern cipher.\n") {
        ;
            }
    }
    var block: Array<Int8>
    if (inOff != 0 || len != in.size)        {
            block = new byte[len];
            System.arraycopy(in, inOff, block, 0, len) {
    }
    else        {
            block = in;
        }
    // transform input into BigInteger
    igInteger        BigInteger input = BigInt(1, block)
    if (debug)        {
            // -DM stdout.print
            stdout.println("input as BigInteger: " + input) {
    }
    var output: Array<Int8>
    if (forEncryption)        {
            output = encrypt(input) {
    }
    else        {
            Vector plain = new Vector();
            NaccacheSternPrivateKeyParameters priv = (NaccacheSternPrivateKeyParameters)key;
            Vector primes = priv.getSmallPrimes();
            // Get Chinese Remainders of CipherText
            for (int i = 0; i < primes.size; i++)
            {
                BigInteger exp = input.modPow(priv.getPhi_n().divide((BigInteger)primes.elementAt(i)), priv.getModulus());
                Vector al = lookup[i];
                if (lookup[i].size() != ((BigInteger)primes.elementAt(i)).intValue())
                {
                    if (debug)
                    {
                        // -DM stdout.println
                        stdout.println("Prime is " + primes.elementAt(i) + ", lookup table has size " + al.size);
                    }
                    throw new InvalidCipherTextException("Error in lookup Array for "
                                    + ((BigInteger)primes.elementAt(i)).intValue()
                                    + ": Size mismatch. Expected ArrayList with length "
                                    + ((BigInteger)primes.elementAt(i)).intValue() + " but found ArrayList of length "
                                    + lookup[i].size());
                }
                int lookedup = al.indexOf(exp);

                if (lookedup == -1)
                {
                    if (debug)
                    {
                        // -DM 3 stdout.print
                        stdout.println("Actual prime is " + primes.elementAt(i));
                        stdout.println("Decrypted value is " + exp);

                        stdout.println("LookupList for " + primes.elementAt(i) + " with size " + lookup[i].size()
                                        + " is: ");
                        for (int j = 0; j < lookup[i].size(); j++)
                        {
                            // -DM stdout.println
                            stdout.println(lookup[i].elementAt(j));
                        }
                    }
                    throw new InvalidCipherTextException("Lookup failed");
                }
                plain.addElement(lookedup);
            }
            BigInteger test = chineseRemainder(plain, primes);

            // Should not be used as an oracle, so reencrypt output to see
            // if it corresponds to input

            // this breaks probabilisic encryption, so disable it. Anyway, we do
            // use the first n primes for key generation, so it is pretty easy
            // to guess them. But as stated in the paper, this is not a security
            // breach. So we can just work with the correct sigma.

            // if (debug) {
            //      stdout.println("Decryption is " + test);
            // }
            // if ((key.getG().modPow(test, key.getModulus())).equals(input)) {
            //      output = test.toByteArray();
            // } else {
            //      if(debug){
            //          stdout.println("Engine seems to be used as an oracle,
            //          returning null");
            //      }
            //      output = null;
            // }

            output = test.toByteArray();

        }
    return output
    }

    public func encrypt(plain: BigInt): Array<Int8> {
    // Always return modulus size values 0-padded at the beginning
    // 0-padding at the beginning is correctly parsed by BigInteger :)
    eginningteger :)        byte[] output = key.getModulus().toByteArray();        output.fill((byte)0);        byte[] tmp = key.getG().modPow(plain, key.getModulus()).toByteArray();        System                .arraycopy(tmp, 0, output, output.size - tmp.size,                        tmp.size);        if (debug)        {
           // -DM stdout.print
            stdout
                    .println("Encrypted value is:  " + BigInt(output));
        }
    return output
    }

    public func addCryptedBlocks(block1: Array<Int8>, block2: Array<Int8>): Array<Int8> {
    // check for correct blocksize
    locksize        if (forEncryption)        {
            if ((block1.size > getOutputBlockSize())
                    || (block2.size > getOutputBlockSize()))
            {
                throw new InvalidCipherTextException(
                        "BlockLength too large for simple addition.\n");
            }
        }
    else        {
            if ((block1.size > getInputBlockSize())
                    || (block2.size > getInputBlockSize()))
            {
                throw new InvalidCipherTextException(
                        "BlockLength too large for simple addition.\n");
            }
        }
    // calculate resulting block
    ing block        BigInteger m1Crypt = BigInt(1, block1)
    let m2Crypt: BigInt = BigInt(1, block2)
    let m1m2Crypt: BigInt = m1Crypt * m2Crypt
    m1m2Crypt = m1m2Crypt.mod(key.getModulus())
    if (debug)        {
            // -DM 3 stdout.print
            stdout.println("c(m1) as BigInteger:....... " + m1Crypt);
            stdout.println("c(m2) as BigInteger:....... " + m2Crypt);
            stdout.println("c(m1)*c(m2)%n = c(m1+m2)%n: " + m1m2Crypt) {
    }
    let output: Array<Int8> = key.getModulus().toByteArray()
    output.fill((byte)0)
    Array::copyOf(m1m2Crypt.toByteArray(),                 m1m2Crypt.toByteArray().length)
    return output
    }

    public func processData(data: Array<Int8>): Array<Int8> {
    if (debug)        {
            // -DM stdout.println
            stdout.println() {
    }
    if (data.size > getInputBlockSize())        {
            int inBlocksize = getInputBlockSize();
            int outBlocksize = getOutputBlockSize();
            if (debug)
            {
                // -DM 3 stdout.print
                stdout.println("Input blocksize is:  " + inBlocksize + " bytes");
                stdout.println("Output blocksize is: " + outBlocksize + " bytes");
                stdout.println("Data has length:.... " + data.size + " bytes");
            }
            int datapos = 0;
            int retpos = 0;
            byte[] retval = new byte[(data.size / inBlocksize + 1) * outBlocksize];
            while (datapos < data.size)
            {
                byte[] tmp;
                if (datapos + inBlocksize < data.size)
                {
                    tmp = processBlock(data, datapos, inBlocksize);
                    datapos += inBlocksize;
                }
                else
                {
                    tmp = processBlock(data, datapos, data.size - datapos);
                    datapos += data.size - datapos;
                }
                if (debug)
                {
                    // -DM stdout.println
                    stdout.println("new datapos is " + datapos);
                }
                if (tmp != null)
                {
                    Array::copyOf(tmp,  tmp.size);
                    
                    retpos += tmp.size;
                }
                else
                {
                    if (debug)
                    {
                        // -DM stdout.println
                        stdout.println("cipher returned null");
                    }
                    throw new InvalidCipherTextException("cipher returned null");
                }
            }
            byte[] ret = new byte[retpos];
            Array::copyOf(retval,  retpos);
            if (debug)
            {
                // -DM stdout.println
                stdout.println("returning " + ret.size + " bytes") {
        ;
            }
            return ret
    }
    else        {
            if (debug)
            {
                // -DM stdout.println
                stdout.println("data size is less then input block size, processing directly");
            }
            return processBlock(data, 0, data.size);
        }
    }

    static public func chineseRemainder(congruences: Vector, primes: Vector): BigInt {
    let retval: BigInt = ZERO
    let all: BigInt = ONE
    for (i in 0..primes.size) {
        all = all * (BigIntegerprimes.elementAt(i))
    }
    for (i in 0..primes.size) {
        let a: BigInt = (primes.elementAt(i) as BigInt)
        let b: BigInt = all / a
        let b_: BigInt = b.modInverse(a)
        let tmp: BigInt = b * b_
        tmp = tmp * (BigIntegercongruences.elementAt(i))
        retval = retval.append(tmp)
    }
    return retval.mod(all)
    }

}