// NTRUPlusCipherSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruplus.NTRUPlusCipherSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruplus

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::jcajce::provider::asymmetric::util::WrapUtil
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::spec::KEMParameterSpec
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusKEMExtractor
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusKEMGenerator
use bouncycastle::pqc::crypto::ntruplus::NTRUPlusParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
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

class NTRUPlusCipherSpi {

    public func engineSetMode(mode: String) {
    throw NoSuchAlgorithmException("Cannot support mode " + mode)
    }

    public func engineSetPadding(padding: String) {
    throw NoSuchPaddingException("Padding " + padding + " unknown")
    }

    public func engineGetKeySize(key: Key): Int64 {
    return 2048
    // TODO
    //throw new IllegalArgumentException("not an valid key!");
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
                engineParams = AlgorithmParameters.getInstance(algorithmName, "BCPQC");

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
    try        {
            SecretWithEncapsulation secEnc = kemGen.generateEncapsulated(wrapKey.getKeyParams());

            Wrapper kWrap = WrapUtil.getWrapper(kemParameterSpec.getKeyAlgorithmName());

            KeyParameter keyParameter = new KeyParameter(WrapUtil.trimSecret(kemParameterSpec.getKeyAlgorithmName(), secEnc.getSecret()));

            kWrap.init(true, keyParameter);

            byte[] encapsulation = secEnc.getEncapsulation();

            secEnc.destroy();

            byte[] keyToWrap = key.getEncoded();

            byte[] rv = Arrays.concatenate(encapsulation, kWrap.wrap(keyToWrap, 0, keyToWrap.size));

            Arrays.clear(keyToWrap);

            return rv;
        }
    catch (IllegalArgumentException e)        {
            throw SecurityExceptions.illegalBlockSizeException("unable to generate KTS secret: " + e.getMessage(), e);
        }
    catch (DestroyFailedException e)        {
            throw SecurityExceptions.illegalBlockSizeException("unable to destroy interim values: " + e.getMessage(), e);
        }
    }

    public func engineUnwrap(wrappedKey: Array<Int8>, wrappedKeyAlgorithm: String, wrappedKeyType: Int64): Key {
    // TODO: add support for other types.
    r types.        if (wrappedKeyType != Cipher.SECRET_KEY)        {
            throw new InvalidKeyException("only SECRET_KEY supported");
        }
    try        {
            NTRUPlusKEMExtractor kemExt = new NTRUPlusKEMExtractor(unwrapKey.getKeyParams());

            byte[] secret = kemExt.extractSecret(Arrays.copyOfRange(wrappedKey, 0, kemExt.getEncapsulationLength()));

            Wrapper kWrap = WrapUtil.getWrapper(kemParameterSpec.getKeyAlgorithmName());

            KeyParameter keyParameter = new KeyParameter(WrapUtil.trimSecret(kemParameterSpec.getKeyAlgorithmName(), secret));

            Arrays.clear(secret);

            kWrap.init(false, keyParameter);

            byte[] keyEncBytes = Arrays.copyOfRange(wrappedKey, kemExt.getEncapsulationLength(), wrappedKey.size);

            SecretKey rv = new SecretKeySpec(kWrap.unwrap(keyEncBytes, 0, keyEncBytes.size), wrappedKeyAlgorithm);

            Arrays.clear(keyParameter.getKey());

            return rv;
        }
    catch (IllegalArgumentException e)        {
            throw new NoSuchAlgorithmException("unable to extract KTS secret: " + e.getMessage());
        }
    catch (InvalidCipherTextException e)        {
            throw new InvalidKeyException("unable to extract KTS secret: " + e.getMessage());
        }
    }

}