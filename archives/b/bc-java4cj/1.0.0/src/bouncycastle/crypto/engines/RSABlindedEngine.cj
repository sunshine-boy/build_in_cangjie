// RSABlindedEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RSABlindedEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::util::BigIntegers
use std::math
use std::security

class RSABlindedEngine {

    public func init(forEncryption: Bool, parameters: CipherParameters) {
    var providedRandom: SecureRandom? = null
    if (parameters instanceof ParametersWithRandom)        {
            ParametersWithRandom withRandom = (ParametersWithRandom)parameters;
            providedRandom = withRandom.getRandom();
            parameters = withRandom.getParameters() {
    }
    core.init(forEncryption, parameters)
    this.key = (RSAKeyParameters)parameters
    this.random = initSecureRandom(key instanceof RSAPrivateCrtKeyParameters, providedRandom)
    }

    public func getInputBlockSize(): Int64 {
    return core.getInputBlockSize()
    }

    public func getOutputBlockSize(): Int64 {
    return core.getOutputBlockSize()
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (key == null)        {
            throw new IllegalStateException("RSA engine not initialised") {
    }
    let input: BigInt = core.convertInput(in, inOff, inLen)
    let result: BigInt = processInput(input)
    return core.convertOutput(result)
    }

    public func initSecureRandom(needed: Bool, provided: SecureRandom): SecureRandom {
    return (if(needed) { CryptoServicesRegistrar.getSecureRandom(provided) } else { null })
    }

    public func processInput(input: BigInt): BigInt {
    if (key instanceof RSAPrivateCrtKeyParameters)        {
            RSAPrivateCrtKeyParameters crtKey = (RSAPrivateCrtKeyParameters)key;

            BigInteger e = crtKey.getPublicExponent();
            if (e != null)   // can't do blinding without a public exponent
            {
                BigInteger m = crtKey.getModulus();

                BigInteger r = BigIntegers.createRandomInRange(ONE, m - ONE, random);
                BigInteger blind = r.modPow(e, m);
                BigInteger unblind = BigIntegers.modOddInverse(m, r);

                BigInteger blindedInput = blind * input.mod(m);
                BigInteger blindedResult = core.processBlock(blindedInput);
                return unblind * blindedResult.mod(m);
            }
        }

        return core.processBlock(input) {
    }
    }

}