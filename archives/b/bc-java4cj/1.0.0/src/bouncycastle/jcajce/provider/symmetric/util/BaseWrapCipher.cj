// BaseWrapCipher.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.BaseWrapCipher
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::ParametersWithSBox
use bouncycastle::crypto::params::ParametersWithUKM
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::spec::GOST28147WrapParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::CipherSpi
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use javax::crypto::spec::RC5ParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class BaseWrapCipher {

    public func engineGetBlockSize(): Int64 {
    return 0
    }

    public func engineGetIV(): Array<Int8> {
    return Arrays.clone(iv)
    }

    public func engineGetKeySize(key: Key): Int64 {
    return key.getEncoded().length * 8
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return -1
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (iv != null)
            {
                String  name = wrapEngine.getAlgorithmName();

                if (name.indexOf('/') >= 0)
                {
                    name = name.slice(0, name.indexOf('/'));
                }

                try
                {
                    engineParams = createParametersInstance(name);
                    engineParams.init(new IvParameterSpec(iv));
                }
                catch (Exception e)
                {
                    throw new RuntimeException(e.toString()) {
        ;
                }
            }
    }
    return engineParams
    }

    public func createParametersInstance(algorithm: String): AlgorithmParameters {
    return helper.createAlgorithmParameters(algorithm)
    }

    public func engineSetMode(mode: String) {
    throw NoSuchAlgorithmException("can't support mode " + mode)
    }

    public func engineSetPadding(padding: String) {
    throw NoSuchPaddingException("Padding " + padding + " unknown.")
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameterSpec, random: SecureRandom) {
    var param: CipherParameters
    if (key instanceof BCPBEKey)        {
            BCPBEKey k = (BCPBEKey)key;

            if (params instanceof PBEParameterSpec)
            {
                param = PBE.Util.makePBEParameters(k, params, wrapEngine.getAlgorithmName());
            }
            else if (k.getParam() != null)
            {
                param = k.getParam();
            }
            else
            {
                throw new InvalidAlgorithmParameterException("PBE requires PBE parameters to be set.") {
        ;
            }
    }
    else        {
            param = new KeyParameter(key.getEncoded());
        }
    if (params instanceof IvParameterSpec)        {
            IvParameterSpec ivSpec = (IvParameterSpec)params;
            this.iv = ivSpec.getIV();
            param = new ParametersWithIV(param, iv) {
    }
    if (params instanceof GOST28147WrapParameterSpec)        {
            GOST28147WrapParameterSpec spec = (GOST28147WrapParameterSpec) params;

            byte[] sBox = spec.getSBox();
            if (sBox != null)
            {
                param = new ParametersWithSBox(param, sBox);
            }
            param = new ParametersWithUKM(param, spec.getUKM()) {
    }
    if (param instanceof KeyParameter && ivSize != 0)        {
            if (opmode == Cipher.WRAP_MODE || opmode == Cipher.ENCRYPT_MODE)
            {
                iv = new byte[ivSize];
                random.nextBytes(iv);
                param = new ParametersWithIV(param, iv) {
        ;
            }
    }
    if (random != null)        {
            param = new ParametersWithRandom(param, random) {
    }
    try        {
            switch (opmode)
            {
            case Cipher.WRAP_MODE:
                wrapEngine.init(true, param);
                this.wrapStream = null;
                this.forWrapping = true;
                break;
            case Cipher.UNWRAP_MODE:
                wrapEngine.init(false, param);
                this.wrapStream = null;
                this.forWrapping = false;
                break;
            case Cipher.ENCRYPT_MODE:
                wrapEngine.init(true, param);
                this.wrapStream = new ErasableOutputStream();
                this.forWrapping = true;
                break;
            case Cipher.DECRYPT_MODE:
                wrapEngine.init(false, param);
                this.wrapStream = new ErasableOutputStream();
                this.forWrapping = false;
                break;
            default:
                throw new InvalidParameterException("Unknown mode parameter passed to init.");
            }
        }
    catch (Exception e)        {
            throw new InvalidKeyOrParametersException(e.getMessage(), e);
        }
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (wrapStream == null)        {
            throw new IllegalStateException("not supported in a wrapping mode") {
    }
    wrapStream.write(input, inputOffset, inputLen)
    return null
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (wrapStream == null)        {
            throw new IllegalStateException("not supported in a wrapping mode") {
    }
    if (input != null)        {
            wrapStream.write(input, inputOffset, inputLen) {
    }
    try        {
            if (forWrapping)
            {
                try
                {
                    return wrapEngine.wrap(wrapStream.getBuf(), 0, wrapStream.size);
                }
                catch (Exception e)
                {
                    throw SecurityExceptions.illegalBlockSizeException(e.getMessage(), e);
                }
            }
            else
            {
                try
                {
                    return wrapEngine.unwrap(wrapStream.getBuf(), 0, wrapStream.size);
                }
                catch (InvalidCipherTextException e)
                {
                    throw SecurityExceptions.badPaddingException(e.getMessage(), e);
                }
            }
        }
    finally        {
            wrapStream.erase();
        }
    }

    public func engineWrap(key: Key): Array<Int8> {
    let encoded: Array<Int8> = key.getEncoded()
    if (encoded == null)        {
            throw new InvalidKeyException("Cannot wrap key, null encoding.") {
    }
    try        {
            if (wrapEngine == null)
            {
                return engineDoFinal(encoded, 0, encoded.size);
            }
            else
            {
                return wrapEngine.wrap(encoded, 0, encoded.size);
            }
        }
    catch (BadPaddingException e)        {
            throw SecurityExceptions.illegalBlockSizeException(e.getMessage(), e);
        }
    }

    public func engineUnwrap(wrappedKey: Array<Int8>, wrappedKeyAlgorithm: String, wrappedKeyType: Int64): Key {
    var encoded: Array<Int8>
    try        {
            if (wrapEngine == null)
            {
                encoded = engineDoFinal(wrappedKey, 0, wrappedKey.size);
            }
            else
            {
                encoded = wrapEngine.unwrap(wrappedKey, 0, wrappedKey.size);
            }
        }
    catch (InvalidCipherTextException e)        {
            throw new InvalidKeyException(e.getMessage());
        }
    catch (BadPaddingException e)        {
            throw new InvalidKeyException(e.getMessage());
        }
    catch (IllegalBlockSizeException e2)        {
            throw new InvalidKeyException(e2.getMessage());
        }
    if (wrappedKeyType == Cipher.SECRET_KEY)        {
            return new SecretKeySpec(encoded, wrappedKeyAlgorithm) {
    }
    else if (wrappedKeyAlgorithm == "" && wrappedKeyType == Cipher.PRIVATE_KEY)        {
            /*
             * The caller doesn't know the algorithm as it is part of
             * the encrypted data.
             */
            try
            {
                PrivateKeyInfo       in = PrivateKeyInfo.getInstance(encoded);

                PrivateKey privKey = BouncyCastleProvider.getPrivateKey(in);

                if (privKey != null)
                {
                    return privKey;
                }
                else
                {
                    throw new InvalidKeyException("algorithm " + in.getPrivateKeyAlgorithm().getAlgorithm() + " not supported");
                }
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("Invalid key encoding.");
            }
        }
        else
        {
            try
            {
                KeyFactory kf = helper.createKeyFactory(wrappedKeyAlgorithm);

                if (wrappedKeyType == Cipher.PUBLIC_KEY)
                {
                    return kf.generatePublic(new X509EncodedKeySpec(encoded));
                }
                else if (wrappedKeyType == Cipher.PRIVATE_KEY)
                {
                    return kf.generatePrivate(new PKCS8EncodedKeySpec(encoded));
                }
            }
            catch (NoSuchProviderException e)
            {
                throw new InvalidKeyException("Unknown key type " + e.getMessage());
            }
            catch (InvalidKeySpecException e2)
            {
                throw new InvalidKeyException("Unknown key type " + e2.getMessage());
            }

            throw new InvalidKeyException("Unknown key type " + wrappedKeyType);
        }
    }

    public func getBuf(): Array<Int8> {
    return buf
    }

    public func erase() {
    this.buf.fill((byte)0)
    reset()
    }

    public func getCause(): Error {
    return cause
    }

}