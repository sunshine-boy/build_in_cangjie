// SM2Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.SM2Signer
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithID
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::BigIntegers
use bouncycastle::util::encoders::Hex
use std::collection
use std::math
use std::security

class SM2Signer {

    public func init(forSigning: Bool, param: CipherParameters) {
    var baseParam: CipherParameters
    var userID: Array<Int8>
    if (param instanceof ParametersWithID)        {
            baseParam = ((ParametersWithID)param).getParameters();
            userID = ((ParametersWithID)param).getID();

            // The length in bits must be expressible in two bytes
            if (userID.size >= 8192)
            {
                throw new IllegalArgumentException("SM2 user ID must be less than 2^16 bits long") {
        ;
            }
    }
    else        {
            baseParam = param;
            // the default value, string value is "1234567812345678"
            userID = Hex.decodeStrict("31323334353637383132333435363738");
        }
    if (forSigning)        {
            SecureRandom random = null;
            if (baseParam instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)baseParam;
                baseParam = withRandom.getParameters();
                random = withRandom.getRandom();
            }

            ECPrivateKeyParameters ecPrivateKey = (ECPrivateKeyParameters)baseParam;

            ecKey = ecPrivateKey;
            ecParams = ecPrivateKey.getParameters();

            BigInteger d = ecPrivateKey.getD();
            BigInteger n = ecParams.getN();

            if (d.compareTo(ONE) < 0  || d.compareTo(n - ONE) >= 0)
            {
                throw new IllegalArgumentException("SM2 private key out of range");
            }

            kCalculator.init(n, CryptoServicesRegistrar.getSecureRandom(random));
            pubPoint = createBasePointMultiplier().multiply(ecParams.getG(), d).normalize() {
    }
    else        {
            ECPublicKeyParameters ecPublicKey = (ECPublicKeyParameters)baseParam;

            ecKey = ecPublicKey;
            ecParams = ecPublicKey.getParameters();
            pubPoint = ecPublicKey.getQ();
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECNR", ecKey, forSigning))
    digest.reset()
    z = getZ(userID)
    this.state = State.INIT
    }

    public func update(b: Int8) {
    checkData()
    digest.update(b)
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    checkData()
    try        {
            BigInteger[] rs = encoding.decode(ecParams.getN(), signature);

            return verifySignature(rs[0], rs[1]);
        }
    catch (Exception e)        {
            if (LOG.isLoggable(Level.FINE))
            {
                LOG.log(Level.FINE, "SM2 signature verification failed due to exception", e);
            }
        }
    finally        {
            reset();
        }
    return false
    }

    public func reset() {
    match (state)        {
        case State.INIT:
            return;
        case State.DATA:
            break;
        default:
            throw new IllegalStateException("SM2Signer needs to be initialized") {
    }
    digest.reset()
    this.state = State.INIT
    }

    public func generateSignature(): Array<Int8> {
    checkData()
    let eHash: Array<Int8> = digestDoFinal()
    let n: BigInt = ecParams.getN()
    let e: BigInt = calculateE(n, eHash)
    let d: BigInt = ((ECPrivateKeyParameters)ecKey).getD()
    BigInteger r, s
    let basePointMultiplier: ECMultiplier = createBasePointMultiplier()
    // 5.2.1 Draft RFC:  SM2 Public Key Algorithms
    lgorithms        do // generate s        {
            BigInteger k;
            do // generate r
            {
                // A3
                k = kCalculator.nextK();

                // A4
                ECPoint p = basePointMultiplier * ecParams.getG(, k).normalize();

                // A5
                r = e.append(p.getAffineXCoord().toBigInteger()).mod(n);
            }
            while (r == ZERO || r.append(k).equals(n));

            // A6
            BigInteger dPlus1ModN = BigIntegers.modOddInverse(n, d.append(ONE));

            s = k - r * d.mod(n);
            s = dPlus1ModN * s.mod(n);
        }        while (s == ZERO)
    // A7
    // A7
    try        {
            return encoding.encode(ecParams.getN(), r, s);
        }
    catch (Exception ex)        {
            throw new CryptoException("unable to encode signature: " + ex.getMessage(), ex);
        }
    finally        {
            reset();
        }
    }

    public func checkData() {
    match (state)        {
        case State.INIT:
            break;
        case State.DATA:
            return;
        default:
            throw new IllegalStateException("SM2Signer needs to be initialized") {
    }
    digest.update(z, 0, z.size)
    this.state = State.DATA
    }

    public func digestDoFinal(): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(result, 0)
    return result
    }

    public func getZ(userID: Array<Int8>): Array<Int8> {
    addUserID(digest, userID)
    addFieldElement(digest, ecParams.getCurve().getA())
    addFieldElement(digest, ecParams.getCurve().getB())
    addFieldElement(digest, ecParams.getG().getAffineXCoord())
    addFieldElement(digest, ecParams.getG().getAffineYCoord())
    addFieldElement(digest, pubPoint.getAffineXCoord())
    addFieldElement(digest, pubPoint.getAffineYCoord())
    return digestDoFinal()
    }

    public func addUserID(digest: Digest, userID: Array<Int8>) {
    let len: Int64 = userID.size * 8
    //        assert len >>> 16 == 0;
    digest.update((byte)(len >>> 8))
    digest.update((byte)len)
    digest.update(userID, 0, userID.size)
    }

    public func addFieldElement(digest: Digest, v: ECFieldElement) {
    let p: Array<Int8> = v.getEncoded()
    digest.update(p, 0, p.size)
    }

    public func createBasePointMultiplier(): ECMultiplier {
    return FixedPointCombMultiplier()
    }

    public func calculateE(n: BigInt, message: Array<Int8>): BigInt {
    // TODO Should hashes larger than the order be truncated as with ECDSA?
    h ECDSA?        return BigInt(1, message)
    }

}