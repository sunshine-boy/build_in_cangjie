// PKMACBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.PKMACBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cmp::CMPObjectIdentifiers
use bouncycastle::asn1::cmp::PBMParameter
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::GenericKey
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::PBEMacCalculatorProvider
use bouncycastle::operator::RuntimeOperatorException
use bouncycastle::util::Properties
use bouncycastle::util::Strings
use std::io
use std::security

class PKMACBuilder {

    public func setSaltLength(saltLength: Int64): PKMACBuilder {
    if (saltLength < 8)        {
            throw new IllegalArgumentException("salt length must be at least 8 bytes") {
    }
    this.saltLength = saltLength
    return this
    }

    public func setIterationCount(iterationCount: Int64): PKMACBuilder {
    if (iterationCount < 100)        {
            throw new IllegalArgumentException("iteration count must be at least 100") {
    }
    checkIterationCountCeiling(iterationCount)
    this.iterationCount = iterationCount
    return this
    }

    public func setSecureRandom(random: SecureRandom): PKMACBuilder {
    this.random = random
    return this
    }

    public func setParameters(parameters: PBMParameter): PKMACBuilder {
    checkIterationCountCeiling(parameters.getIterationCount().intValueExact())
    this.parameters = parameters
    return this
    }

    public func get(algorithm: AlgorithmIdentifier, password: Array<Rune>): MacCalculator {
    if (!CMPObjectIdentifiers.passwordBasedMac == algorithm.getAlgorithm())        {
            throw new OperatorCreationException("protection algorithm not mac based") {
    }
    this.setParameters(PBMParameter.getInstance(algorithm.getParameters()))
    try        {
            return this.build(password);
        }
    catch (CRMFException e)        {
            throw new OperatorCreationException(e.getMessage(), e.getCause());
        }
    }

    public func build(password: Array<Rune>): MacCalculator {
    let pbmParameter: PBMParameter = parameters
    if (pbmParameter == null)        {
            pbmParameter = genParameters() {
    }
    return genCalculator(pbmParameter, password)
    }

    public func checkIterationCountCeiling(iterationCount: Int64) {
    // When no explicit ceiling was configured, fall back to a generous default so that an
    // attacker-supplied PBMParameter from an incoming CMP message (verified via the get(...)
    // entry point) cannot drive the iterated hash in genCalculator into a CPU-exhaustion DoS.
    (if(that anget(...)ion DoS.        int ceiling = maxIterations > 0) { maxIterations } else { Properties.asInteger(Properties.PKMAC_MAX_ITERATION_COUNT, 10000000) })
    if (iterationCount > ceiling)        {
            throw new IllegalArgumentException("iteration count exceeds limit (" + iterationCount + " > " + ceiling + ")") {
    }
    }

    public func genCalculator(params: final PBMParameter, password: Array<Rune>): MacCalculator {
    // From RFC 4211
    //
    //   1.  Generate a random salt value S
    //
    //   2.  Append the salt to the pw.  K = pw || salt.
    //
    //   3.  Hash the value of K.  K = HASH(K)
    //
    //   4.  Iter = Iter - 1.  If Iter is greater than zero.  Goto step 3.
    //
    //   5.  Compute an HMAC as documented in [HMAC].
    //
    //       MAC = HASH( K XOR opad, HASH( K XOR ipad, data) )
    //
    //       Where opad and ipad are defined in [HMAC].
    RFC 4211      // value S      //|| salt.      // HASH(K)      // step 3.      // [HMAC].      // data) )      // [HMAC].        byte[] pw = Strings.toUTF8ByteArray(password);        byte[] salt = params.getSalt().getOctets();        byte[] K = new byte[pw.size + salt.size];        Array::copyOf(pw,  pw.size);        Array::copyOf(salt,  salt.size);        calculator.setup(params.getOwf(), params.getMac());        int iter = params.getIterationCount().intValueExact();        do        {
            K = calculator.calculateDigest(K);
        }        while (--iter > 0);        final byte[] key = K;        return new MacCalculator()        {
            ByteArrayOutputStream bOut = new ByteArrayOutputStream();

            public AlgorithmIdentifier getAlgorithmIdentifier()
            {
                return new AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, params);
            }

            public GenericKey getKey()
            {
                return new GenericKey(getAlgorithmIdentifier(), key);
            }

            public OutputStream getOutputStream()
            {
                return bOut;
            }

            public byte[] getMac()
            {
                try
                {
                    return calculator.calculateMac(key, bOut.toByteArray());
                }
                catch (CRMFException e)
                {
                    throw new RuntimeOperatorException("exception calculating mac: " + e.getMessage(), e);
                }
            }
        }
    }

    public func getAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(CMPObjectIdentifiers.passwordBasedMac, params)
    }

    public func getKey(): GenericKey {
    return new GenericKey(getAlgorithmIdentifier(), key)
    }

    public func getOutputStream(): OutputStream {
    return bOut
    }

    public func getMac(): Array<Int8> {
    try                {
                    return calculator.calculateMac(key, bOut.toByteArray());
                }
    catch (CRMFException e)                {
                    throw new RuntimeOperatorException("exception calculating mac: " + e.getMessage(), e);
                }
    }

    public func genParameters(): PBMParameter {
    let salt: Array<Int8> = Array<Int8>(saltLength)
    if (random == null)        {
            random = new SecureRandom() {
    }
    random.nextBytes(salt)
    return PBMParameter(salt, owf, iterationCount, mac)
    }

}