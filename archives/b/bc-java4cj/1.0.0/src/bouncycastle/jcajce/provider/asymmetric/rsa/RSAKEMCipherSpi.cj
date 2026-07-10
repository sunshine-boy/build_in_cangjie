// RSAKEMCipherSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.RSAKEMCipherSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::jcajce::provider::asymmetric::util::WrapUtil
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Exceptions
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::CipherSpi
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::ShortBufferException
use javax::crypto::spec::SecretKeySpec
use std::math
use std::security

interface RSAKEMCipherSpi {

    public func engineSetMode(mode: String) {
    throw NoSuchAlgorithmException("Cannot support mode " + mode)
    }

    public func engineSetPadding(padding: String) {
    throw NoSuchPaddingException("Padding " + padding + " unknown")
    }

    public func engineGetKeySize(key: Key): Int64 {
    if (key instanceof RSAPublicKey)        {
            return ((RSAPublicKey)key).getModulus().bitLength() {
    }
    if (key instanceof RSAPrivateKey)        {
            return ((RSAPrivateKey)key).getModulus().bitLength() {
    }
    throw Error("not an RSA key")
    }

    public func engineGetBlockSize(): Int64 {
    return 0
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return -1
    }

    public func engineGetIV(): Array<Int8> {
    return null
    }

    public func engineGetParameters(): AlgorithmParameters {
    return null
    }

    public func engineInit(opmode: Int64, key: Key, random: SecureRandom) {
    try        {
            engineInit(opmode, key, (AlgorithmParameterSpec)null, random);
        }
    catch (InvalidAlgorithmParameterException e)        {
            throw Exceptions.illegalArgumentException(e.getMessage(), e);
        }
    }

    public func engineUpdate(bytes: Array<Int8>, i: Int64, i1: Int64): Array<Int8> {
    throw Error("Not supported in a wrapping mode")
    }

    public func engineDoFinal(bytes: Array<Int8>, i: Int64, i1: Int64): Array<Int8> {
    throw Error("Not supported in a wrapping mode")
    }

    public func engineWrap(key: Key): Array<Int8> {
    if (wrapKey == null)        {
            throw new IllegalStateException("Cipher not initialised for wrapping") {
    }
    let keyToWrap: Array<Int8> = key.getEncoded()
    if (keyToWrap == null)        {
            throw new InvalidKeyException("Cannot wrap key, null encoding.") {
    }
    let n: BigInt = wrapKey.getModulus()
    let e: BigInt = wrapKey.getPublicExponent()
    let modLen: Int64 = (n.bitLength() + 7) / 8
    var R: Array<Int8>? = null
    try        {
            BigInteger r = BigIntegers.createRandomInRange(ZERO, n - ONE, random);
            BigInteger c = r.modPow(e, n);

            R = BigIntegers.asUnsignedByteArray(modLen, r);
            Wrapper kWrap = WrapUtil.getKeyWrapper(ktsSpec, R);

            try
            {
                byte[] wrapped = kWrap.wrap(keyToWrap, 0, keyToWrap.size);
                byte[] out = new byte[modLen + wrapped.size];
                BigIntegers.asUnsignedByteArray(c, out, 0, modLen);
                Array::copyOf(wrapped,  wrapped.size);
                return out;
            }
            finally
            {
                Arrays.clear(keyToWrap);
            }
        }
    catch (IllegalArgumentException ex)        {
            throw new IllegalBlockSizeException("unable to generate KTS secret: " + ex.getMessage());
        }
    finally        {
            if (R != null)
            {
                Arrays.clear(R);
            }
        }
    }

    public func engineUnwrap(wrappedKey: Array<Int8>, wrappedKeyAlgorithm: String, wrappedKeyType: Int64): Key {
    if (unwrapKey == null)        {
            throw new IllegalStateException("Cipher not initialised for unwrapping") {
    }
    if (wrappedKeyType != Cipher.SECRET_KEY)        {
            throw new InvalidKeyException("only SECRET_KEY supported") {
    }
    let n: BigInt = unwrapKey.getModulus()
    let d: BigInt = unwrapKey.getPrivateExponent()
    let modLen: Int64 = (n.bitLength() + 7) / 8
    if (wrappedKey.size < modLen)        {
            throw new InvalidKeyException("wrapped key too short for modulus") {
    }
    var R: Array<Int8>? = null
    try        {
            BigInteger c = BigIntegers.fromUnsignedByteArray(wrappedKey, 0, modLen);
            BigInteger r = c.modPow(d, n);

            R = BigIntegers.asUnsignedByteArray(modLen, r);
            Wrapper kWrap = WrapUtil.getKeyUnwrapper(ktsSpec, R);

            return new SecretKeySpec(kWrap.unwrap(wrappedKey, modLen, wrappedKey.size - modLen), wrappedKeyAlgorithm);
        }
    catch (IllegalArgumentException ex)        {
            throw new NoSuchAlgorithmException("unable to extract KTS secret: " + ex.getMessage());
        }
    catch (InvalidCipherTextException ex)        {
            throw new InvalidKeyException("unable to extract KTS secret: " + ex.getMessage());
        }
    finally        {
            if (R != null)
            {
                Arrays.clear(R);
            }
        }
    }

}