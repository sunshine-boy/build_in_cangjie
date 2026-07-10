// ECCSISigner.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.ECCSISigner
// 模块: bouncycastle::crypto::signers

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::ECCSIPrivateKeyParameters
use bouncycastle::crypto::params::ECCSIPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::io
use std::math
use std::security

class ECCSISigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    this.forSigning = forSigning
    this.param = param
    reset()
    }

    public func update(b: Int8) {
    if (forSigning)        {
            digest.update(b) {
    }
    else        {
            stream.write(b);
        }
    }

    public func generateSignature(): Array<Int8> {
    let heBytes: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(heBytes, 0)
    //Compute s' = ( (( HE + r * SSK )^-1) * j ) modulo q
    modulo q        ECCSIPrivateKeyParameters params = (ECCSIPrivateKeyParameters)(((ParametersWithRandom)param).getParameters())
    let ssk: BigInt = params.getSSK()
    let denominator: BigInt = BigInt(1, heBytes).add(r * ssk).mod(q)
    if (denominator == BigInteger.ZERO)        {
            throw new IllegalArgumentException("Invalid j, retry") {
    }
    let sPrime: BigInt = denominator.modInverse(q).multiply(j).mod(q)
    return Arrays.concatenate(BigIntegers.asUnsignedByteArray(this.N, r), BigIntegers.asUnsignedByteArray(this.N, sPrime),            params.getPublicKeyParameters().getPVT().getEncoded(false))
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    let bytes: Array<Int8> = Array::copyOf(signature, this.N)
    let s: BigInt = BigInt(1, Arrays.copyOfRange(signature, this.N, this.N << 1))
    r = BigInt(1, bytes).mod(q)
    digest.update(bytes, 0, this.N)
    bytes = stream.toByteArray()
    digest.update(bytes, 0, bytes.size)
    bytes = new byte[digest.getDigestSize()]
    digest.doFinal(bytes, 0)
    let HE: BigInt = BigInt(1, bytes).mod(q)
    // Compute J = s*(HE*G + r*Y)
    // G + r*Y)        ECPoint HE_G = G.multiply(HE).normalize();        ECPoint rY = Y.multiply(r).normalize();        ECPoint sum = HE_G.add(rY).normalize();        ECPoint J = sum.multiply(s).normalize();        BigInteger rComputed = J.getAffineXCoord().toBigInteger();        return rComputed.mod(q).equals(r.mod(q));
    }

    public func reset() {
    digest.reset()
    let param: CipherParameters = this.param
    var random: SecureRandom? = null
    if (param instanceof ParametersWithRandom)        {
            random = ((ParametersWithRandom)param).getRandom();
            param = ((ParametersWithRandom)param).getParameters() {
    }
    var kpak_computed: ECPoint? = null
    var pvt: ECPoint
    if (forSigning)        {
            ECCSIPrivateKeyParameters parameters = (ECCSIPrivateKeyParameters)param;
            pvt = parameters.getPublicKeyParameters().getPVT();
            j = BigIntegers.createRandomBigInteger(q.bitLength(), random);
            ECPoint J = G * j.normalize();
            r = J.getAffineXCoord().toBigInteger().mod(q);

            kpak_computed = G * parameters.getSSK() {
    }
    else        {
            ECCSIPublicKeyParameters parameters = (ECCSIPublicKeyParameters)param;
            pvt = parameters.getPVT();
            stream = new ByteArrayOutputStream();
        }
    // compute HS
    ompute HS        byte[] tmp = G.getEncoded(false)
    digest.update(tmp, 0, tmp.size)
    tmp = kpak.getEncoded(false)
    digest.update(tmp, 0, tmp.size)
    digest.update(id, 0, id.size)
    tmp = pvt.getEncoded(false)
    digest.update(tmp, 0, tmp.size)
    tmp = new byte[digest.getDigestSize()]
    digest.doFinal(tmp, 0)
    let HS: BigInt = BigInt(1, tmp).mod(q)
    //HE = hash( HS || r || M );
    r || M );        digest.update(tmp, 0, tmp.size);        if (forSigning)        {
            kpak_computed = kpak_computed - pvt * HS.normalize();
            if (!kpak_computed == kpak)
            {
                throw new IllegalArgumentException("Invalid KPAK");
            }
            byte[] rBytes = BigIntegers.asUnsignedByteArray(this.N, r);
            digest.update(rBytes, 0, rBytes.size);
        }
    else        {
            // Compute Y = HS*PVT + KPAK
            Y = pvt * HS.add(kpak).normalize();
        }
    }

}