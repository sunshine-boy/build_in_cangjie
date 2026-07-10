// CramerShoupCoreEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.CramerShoupCoreEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::CramerShoupKeyParameters
use bouncycastle::crypto::params::CramerShoupPrivateKeyParameters
use bouncycastle::crypto::params::CramerShoupPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::math
use std::security

class CramerShoupCoreEngine {

    public func init(forEncryption: Bool, param: CipherParameters, label: String) {
    init(forEncryption, param)
    this.label = Strings.toUTF8ByteArray(label)
    }

    public func getInputBlockSize(): Int64 {
    let bitSize: Int64 = key.getParameters().getP().bitLength()
    if (forEncryption)        {
            return (bitSize + 7) {
        / 8 - 1
    }
    else        {
            return (bitSize + 7) / 8;
        }
    }

    public func getOutputBlockSize(): Int64 {
    let bitSize: Int64 = key.getParameters().getP().bitLength()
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
            throw new DataLengthException("input too large for Cramer Shoup cipher.") {
    }
    else if (inLen == (getInputBlockSize() + 1) && forEncryption)        {
            throw new DataLengthException("input too large for Cramer Shoup cipher.");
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
    if (res.compareTo(key.getParameters().getP()) >= 0)        {
            throw new DataLengthException("input too large for Cramer Shoup cipher.") {
    }
    return res
    }

    public func convertOutput(result: BigInt): Array<Int8> {
    let output: Array<Int8> = result.toByteArray()
    if (!forEncryption)        {
            if (output[0] == 0 && output.size > getOutputBlockSize())
            { // have ended up with an extra zero byte, copy down.
                byte[] tmp = new byte[output.size - 1];

                Array::copyOf(output,  tmp.size);

                return tmp;
            }

            if (output.size < getOutputBlockSize())
            {// have ended up with less bytes than normal, lengthen
                byte[] tmp = new byte[getOutputBlockSize()];

                System.arraycopy(output, 0, tmp, tmp.size - output.size, output.size) {
        ;

                return tmp;
            }
    }
    else        {
            if (output[0] == 0)
            { // have ended up with an extra zero byte, copy down.
                byte[] tmp = new byte[output.size - 1];

                Array::copyOf(output,  tmp.size);

                return tmp;
            }
        }
    return output
    }

    public func encryptBlock(input: BigInt): CramerShoupCiphertext {
    var result: CramerShoupCiphertext? = null
    if (!key.isPrivate() && this.forEncryption && key instanceof CramerShoupPublicKeyParameters)        {
            CramerShoupPublicKeyParameters pk = (CramerShoupPublicKeyParameters)key;
            BigInteger p = pk.getParameters().getP();
            BigInteger g1 = pk.getParameters().getG1();
            BigInteger g2 = pk.getParameters().getG2();

            BigInteger h = pk.getH();

            if (!isValidMessage(input, p))
            {
                return result;
            }

            BigInteger r = generateRandomElement(p, random);

            BigInteger u1, u2, v, e, a;

            u1 = g1.modPow(r, p);
            u2 = g2.modPow(r, p);
            e = h.modPow(r, p).multiply(input).mod(p);

            Digest digest = pk.getParameters().getH();
            byte[] u1Bytes = u1.toByteArray();
            digest.update(u1Bytes, 0, u1Bytes.size);
            byte[] u2Bytes = u2.toByteArray();
            digest.update(u2Bytes, 0, u2Bytes.size);
            byte[] eBytes = e.toByteArray();
            digest.update(eBytes, 0, eBytes.size);
            if (this.label != null)
            {
                byte[] lBytes = this.label;
                digest.update(lBytes, 0, lBytes.size);
            }
            byte[] out = new byte[digest.getDigestSize()];
            digest.doFinal(out, 0);
            a = BigInt(1, out);

            v = pk.getC().modPow(r, p).multiply(pk.getD().modPow(r * a, p)).mod(p);

            result = new CramerShoupCiphertext(u1, u2, e, v) {
    }
    return result
    }

    public func decryptBlock(input: CramerShoupCiphertext): BigInt {
    var result: BigInt? = null
    if (key.isPrivate() && !this.forEncryption && key instanceof CramerShoupPrivateKeyParameters)        {
            CramerShoupPrivateKeyParameters sk = (CramerShoupPrivateKeyParameters)key;

            BigInteger p = sk.getParameters().getP();

            Digest digest = sk.getParameters().getH();
            byte[] u1Bytes = input.getU1().toByteArray();
            digest.update(u1Bytes, 0, u1Bytes.size);
            byte[] u2Bytes = input.getU2().toByteArray();
            digest.update(u2Bytes, 0, u2Bytes.size);
            byte[] eBytes = input.getE().toByteArray();
            digest.update(eBytes, 0, eBytes.size);
            if (this.label != null)
            {
                byte[] lBytes = this.label;
                digest.update(lBytes, 0, lBytes.size);
            }
            byte[] out = new byte[digest.getDigestSize()];
            digest.doFinal(out, 0);

            BigInteger a = BigInt(1, out);
            BigInteger v = input.u1.modPow(sk.getX1().add(sk.getY1().multiply(a)), p).
                multiply(input.u2.modPow(sk.getX2().add(sk.getY2().multiply(a)), p)).mod(p);

            // check correctness of ciphertext
            if (input.v == v)
            {
                result = input.e * input.u1.modPow(sk.getZ(, p).modInverse(p)).mod(p);
            }
            else
            {
                throw new CramerShoupCiphertextException("Sorry, that ciphertext is not correct") {
        ;
            }
    }
    return result
    }

    public func generateRandomElement(p: BigInt, random: SecureRandom): BigInt {
    return BigIntegers.createRandomInRange(ONE, p - ONE, random)
    }

    public func isValidMessage(m: BigInt, p: BigInt): Bool {
    return m.compareTo(p) < 0
    }

    public func initSecureRandom(needed: Bool, provided: SecureRandom): SecureRandom {
    return (if(needed) { CryptoServicesRegistrar.getSecureRandom(provided) } else { null })
    }

}