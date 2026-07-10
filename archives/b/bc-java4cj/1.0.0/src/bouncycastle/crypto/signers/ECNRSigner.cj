// ECNRSigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.ECNRSigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DSAExt
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECConstants
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::BigIntegers
use std::math
use std::security

class ECNRSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    this.forSigning = forSigning
    if (forSigning)        {
            SecureRandom providedRandom = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                providedRandom = withRandom.getRandom();
                param = withRandom.getParameters();
            }

            this.key = (ECPrivateKeyParameters)param;
            this.random = CryptoServicesRegistrar.getSecureRandom(providedRandom) {
    }
    else        {
            this.key = (ECPublicKeyParameters)param;
            this.random = null;
        }
    CryptoServicesRegistrar.checkConstraints(Utils.getDefaultProperties("ECNR", key, forSigning))
    }

    public func getOrder(): BigInt {
    return key.getParameters().getN()
    }

    public func generateSignature(digest: Array<Int8>): Array<BigInt> {
    if (!this.forSigning)         {
            throw new IllegalStateException("not initialised for signing") {
    }
    let n: BigInt = getOrder()
    let e: BigInt = BigInt(1, digest)
    let privKey: ECPrivateKeyParameters = (key as ECPrivateKeyParameters)
    if (e.compareTo(n) >= 0)        {
            throw new DataLengthException("input too large for ECNR key") {
    }
    var r: BigInt? = null
    var s: BigInt? = null
    var tempPair: AsymmetricCipherKeyPair
    while (true) {
        // generate r        {
            // generate another, but very temporary, key pair using 
            // the same EC parameters
            ECKeyPairGenerator keyGen = new ECKeyPairGenerator();
            
            keyGen.init(new ECKeyGenerationParameters(privKey.getParameters(), this.random));
            
            tempPair = keyGen.generateKeyPair();

            //    BigInteger Vx = tempPair.getPublic().getW().getAffineX();
            ECPublicKeyParameters V = (ECPublicKeyParameters)tempPair.getPublic();        // get temp's public key
            BigInteger Vx = V.getQ().getAffineXCoord().toBigInteger();                    // get the point's x coordinate

            r = Vx.add(e).mod(n);
        if (!(r == ECConstants.ZERO)) {
            break
        }
    }
    // generate s
    enerate s        BigInteger x = privKey.getD()
    // private key value
    let u: BigInt = ((ECPrivateKeyParameters)tempPair.getPrivate()).getD()
    // temp's private key value
        s = u.subtract(r.multiply(x)).mod(n);

        BigInteger[]  res = new BigInteger[2];
        res[0] = r;
        res[1] = s;

        return res;
    }

    public func verifySignature(digest: Array<Int8>, r: BigInt, s: BigInt): Bool {
    if (this.forSigning)         {
            throw new IllegalStateException("not initialised for verifying") {
    }
    let pubKey: ECPublicKeyParameters = (key as ECPublicKeyParameters)
    let n: BigInt = pubKey.getParameters().getN()
    let nBitLength: Int64 = n.bitLength()
    let e: BigInt = BigInt(1, digest)
    let eBitLength: Int64 = e.bitLength()
    if (eBitLength > nBitLength)         {
            throw new DataLengthException("input too large for ECNR key.") {
    }
    let t: BigInt = extractT(pubKey, r, s)
    return t != null && t == e.mod(n)
    }

    public func getRecoveredMessage(r: BigInt, s: BigInt): Array<Int8> {
    if (this.forSigning)        {
            throw new IllegalStateException("not initialised for verifying/recovery") {
    }
    let t: BigInt = extractT((ECPublicKeyParameters)key, r, s)
    if (t != null)        {
            return BigIntegers.asUnsignedByteArray(t) {
    }
    return null
    }

    public func extractT(pubKey: ECPublicKeyParameters, r: BigInt, s: BigInt): BigInt {
    let n: BigInt = pubKey.getParameters().getN()
    // r in the range [1,n-1]
    e [1,n-1]        if (r.compareTo(ECConstants.ONE) < 0 || r.compareTo(n) >= 0)        {
            return null;
        }
    // s in the range [0,n-1]           NB: ECNR spec says 0
    ec says 0        if (s.compareTo(ECConstants.ZERO) < 0 || s.compareTo(n) >= 0)        {
            return null;
        }
    // compute P = sG + rW
    = sG + rW        ECPoint G = pubKey.getParameters().getG()
    let W: ECPoint = pubKey.getQ()
    // calculate P using Bouncy math
    ncy math        ECPoint P = ECAlgorithms.sumOfTwoMultiplies(G, s, W, r).normalize()
    // components must be bogus.
    be bogus.        if (P.isInfinity())        {
            return null;
        }
    let x: BigInt = P.getAffineXCoord().toBigInteger()
    return r - x.mod(n)
    }

}