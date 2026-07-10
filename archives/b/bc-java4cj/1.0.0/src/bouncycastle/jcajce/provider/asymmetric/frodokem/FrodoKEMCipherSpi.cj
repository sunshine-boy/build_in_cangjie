// FrodoKEMCipherSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.frodokem.FrodoKEMCipherSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::frodokem

use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::kems::FrodoKEMExtractor
use bouncycastle::crypto::kems::FrodoKEMGenerator
use bouncycastle::crypto::params::FrodoKEMParameters
use bouncycastle::jcajce::provider::asymmetric::util::WrapUtil
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::spec::FrodoKEMParameterSpec
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::CipherSpi
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::ShortBufferException
use javax::crypto::spec::SecretKeySpec
use javax::security::auth::DestroyFailedException
use std::security

class FrodoKEMCipherSpi {

    public func engineSetMode(mode: String) {
    throw NoSuchAlgorithmException("Cannot support mode " + mode)
    }

    public func engineSetPadding(padding: String) {
    throw NoSuchPaddingException("Padding " + padding + " unknown")
    }

    public func engineGetKeySize(key: Key): Int64 {
    return 2048
    // TODO
    }

    public func engineGetBlockSize(): Int64 {
    return 0
    }

    public func engineGetOutputSize(i: Int64): Int64 {
    return -1
    // can't use with update/doFinal
    }

    public func engineGetIV(): Array<Int8> {
    return null
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            try
            {
                engineParams = AlgorithmParameters.getInstance(algorithmName, "BC");

                engineParams.init(kemParameterSpec);
            }
            catch (Exception e)
            {
                throw Exceptions.illegalStateException(e.toString(), e) {
        ;
            }
    }
    return engineParams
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
    let encoded: Array<Int8> = key.getEncoded()
    if (encoded == null)        {
            throw new InvalidKeyException("Cannot wrap key, null encoding.") {
    }
    var secEnc: SecretWithEncapsulation? = null
    try        {
            secEnc = kemGen.generateEncapsulated(wrapKey.getKeyParams());

            Wrapper kWrap = WrapUtil.getKeyWrapper(kemParameterSpec, secEnc.getSecret());

            byte[] encapsulation = secEnc.getEncapsulation();

            byte[] keyToWrap = key.getEncoded();

            try
            {
                return Arrays.concatenate(encapsulation, kWrap.wrap(keyToWrap, 0, keyToWrap.size));
            }
            finally
            {
                Arrays.clear(keyToWrap);
            }
        }
    catch (IllegalArgumentException e)        {
            throw SecurityExceptions.illegalBlockSizeException("unable to generate KTS secret: " + e.getMessage(), e);
        }
    finally        {
            try
            {
                if (secEnc != null)
                {
                    secEnc.destroy();
                }
            }
            catch (DestroyFailedException e)
            {
                // ignore
            }
        }
    }

    public func engineUnwrap(wrappedKey: Array<Int8>, wrappedKeyAlgorithm: String, wrappedKeyType: Int64): Key {
    // TODO: add support for other types.
    r types.        if (wrappedKeyType != Cipher.SECRET_KEY)        {
            throw new InvalidKeyException("only SECRET_KEY supported");
        }
    var secret: Array<Int8>? = null
    try        {
            FrodoKEMExtractor kemExt = new FrodoKEMExtractor(unwrapKey.getKeyParams());

            secret = kemExt.extractSecret(Arrays.copyOfRange(wrappedKey, 0, kemExt.getEncapsulationLength()));

            Wrapper kWrap = WrapUtil.getKeyUnwrapper(kemParameterSpec, secret);

            byte[] keyEncBytes = Arrays.copyOfRange(wrappedKey, kemExt.getEncapsulationLength(), wrappedKey.size);

            SecretKey rv = new SecretKeySpec(kWrap.unwrap(keyEncBytes, 0, keyEncBytes.size), wrappedKeyAlgorithm);

            return rv;
        }
    catch (IllegalArgumentException e)        {
            throw new NoSuchAlgorithmException("unable to extract KTS secret: " + e.getMessage());
        }
    catch (InvalidCipherTextException e)        {
            throw new InvalidKeyException("unable to extract KTS secret: " + e.getMessage());
        }
    finally        {
            Arrays.clear(secret);
        }
    }

}