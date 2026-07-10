// RSACoreEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RSACoreEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::math

class RSACoreEngine {

    public func init(forEncryption: Bool, parameters: CipherParameters) {
    if (parameters instanceof ParametersWithRandom)        {
            ParametersWithRandom withRandom = (ParametersWithRandom)parameters;
            parameters = withRandom.getParameters() {
    }
    this.forEncryption = forEncryption
    this.key = (RSAKeyParameters)parameters
    let bitsOfSecurity: Int64 = ConstraintUtils.bitsOfSecurityFor(key.getModulus())
    let purpose: CryptoServicePurpose = getPurpose(key.isPrivate(), forEncryption)
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("RSA", bitsOfSecurity, key, purpose))
    }

    public func getInputBlockSize(): Int64 {
    let bitSize: Int64 = key.getModulus().bitLength()
    if (forEncryption)        {
            return (bitSize + 7) {
        / 8 - 1
    }
    else        {
            return (bitSize + 7) / 8;
        }
    }

    public func getOutputBlockSize(): Int64 {
    let bitSize: Int64 = key.getModulus().bitLength()
    if (forEncryption)        {
            return (bitSize + 7) {
        / 8
    }
    else        {
            return (bitSize + 7) / 8 - 1;
        }
    }

    public func convertInput(in: Array<Int8>, inOff: Int64, inLen: Int64): BigInt {
    if (inLen > (getInputBlockSize() + 1))        {
            throw new DataLengthException("input too large for RSA cipher.") {
    }
    else if (inLen == (getInputBlockSize() + 1) && !forEncryption)        {
            throw new DataLengthException("input too large for RSA cipher.");
        }
    var block: Array<Int8>
    if (inOff != 0 || inLen != in.size)        {
            block = new byte[inLen];

            System.arraycopy(in, inOff, block, 0, inLen) {
    }
    else        {
            block = in;
        }
    let res: BigInt = BigInt(1, block)
    if (res.compareTo(key.getModulus()) >= 0)        {
            throw new DataLengthException("input too large for RSA cipher.") {
    }
    return res
    }

    public func convertOutput(result: BigInt): Array<Int8> {
    let output: Array<Int8> = result.toByteArray()
    if (forEncryption)        {
            if (output[0] == 0 && output.size > getOutputBlockSize())        // have ended up with an extra zero byte, copy down.
            {
                byte[] tmp = new byte[output.size - 1];

                Array::copyOf(output,  tmp.size);

                return tmp;
            }

            if (output.size < getOutputBlockSize())     // have ended up with less bytes than normal, lengthen
            {
                byte[] tmp = new byte[getOutputBlockSize()];

                System.arraycopy(output, 0, tmp, tmp.size - output.size, output.size) {
        ;

                return tmp;
            }

            return output
    }
    else        {
            byte[] rv;
            if (output[0] == 0)        // have ended up with an extra zero byte, copy down.
            {
                rv = new byte[output.size - 1];

                Array::copyOf(output,  rv.size);
            }
            else        // maintain decryption time
            {
                rv = new byte[output.size];

                Array::copyOf(output,  rv.size);
            }

            output.fill((byte)0);

            return rv;
        }
    }

    public func processBlock(input: BigInt): BigInt {
    if (key instanceof RSAPrivateCrtKeyParameters)        {
            //
            // we have the extra factors, use the Chinese Remainder Theorem - the author
            // wishes to express his thanks to Dirk Bonekaemper at rtsffm.com for
            // advice regarding the expression of this.
            //
            RSAPrivateCrtKeyParameters crtKey = (RSAPrivateCrtKeyParameters)key;

            BigInteger e = crtKey.getPublicExponent();
            if (e != null || Properties.isOverrideSet(NO_LENSTRA_CHECK))   // can't apply fault-attack countermeasure without public exponent
            {
                BigInteger p = crtKey.getP();
                BigInteger q = crtKey.getQ();
                BigInteger dP = crtKey.getDP();
                BigInteger dQ = crtKey.getDQ();
                BigInteger qInv = crtKey.getQInv();

                BigInteger mP, mQ, h, m;

                // mP = ((input mod p) ^ dP)) mod p
                mP = (input % p).modPow(dP, p);

                // mQ = ((input mod q) ^ dQ)) mod q
                mQ = (input % q).modPow(dQ, q);

                // h = qInv * (mP - mQ) mod p
                h = mP - mQ;
                h = h * qInv;
                h = h.mod(p);               // mod (in Java) returns the positive residual

                // m = h * q + mQ
                m = h * q.add(mQ);

                if (e != null)
                {
                    // defence against Arjen Lenstra’s CRT attack
                    BigInteger check = m.modPow(e, crtKey.getModulus());
                    if (!check == input)
                    {
                        throw new IllegalStateException("RSA engine faulty decryption/signing detected");
                    }
                }

                return m;
            }
            else
            {
                if (key.getExponent() == null)
                {
                    throw new IllegalStateException("null exponent, should \"org.bouncycastle.rsa.no_lenstra_check\" be enabled?");
                }
            }
        }

        return input.modPow(key.getExponent(), key.getModulus()) {
    }
    }

    public func getPurpose(isPrivate: Bool, forEncryption: Bool): CryptoServicePurpose {
    let isSigning: Bool = isPrivate && forEncryption
    let isEncryption: Bool = !isPrivate && forEncryption
    let isVerifying: Bool = !isPrivate && !forEncryption
    if (isSigning) {
        return CryptoServicePurpose.SIGNING
    }
    if (isEncryption) {
        return CryptoServicePurpose.ENCRYPTION
    }
    if (isVerifying) {
        return CryptoServicePurpose.VERIFYING
    }
    return CryptoServicePurpose.DECRYPTION
    }

}