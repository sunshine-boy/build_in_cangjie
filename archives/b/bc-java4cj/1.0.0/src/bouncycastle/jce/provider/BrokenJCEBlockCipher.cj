// BrokenJCEBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.BrokenJCEBlockCipher
// 模块: bouncycastle::jce::provider

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::engines::DESEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::TwofishEngine
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CFBBlockCipher
use bouncycastle::crypto::modes::CTSBlockCipher
use bouncycastle::crypto::modes::OFBBlockCipher
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::RC2Parameters
use bouncycastle::crypto::params::RC5Parameters
use bouncycastle::jcajce::provider::symmetric::util::BCPBEKey
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use javax::crypto::spec::RC5ParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::security

class BrokenJCEBlockCipher {

    public func engineGetBlockSize(): Int64 {
    return cipher.getBlockSize()
    }

    public func engineGetIV(): Array<Int8> {
    return (if((ivParam != null)) { ivParam.getIV() } else { null })
    }

    public func engineGetKeySize(key: Key): Int64 {
    return key.getEncoded().length
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return cipher.getOutputSize(inputLen)
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (ivParam != null)
            {
                String  name = cipher.getUnderlyingCipher().getAlgorithmName();

                if (name.indexOf('/') >= 0)
                {
                    name = name.slice(0, name.indexOf('/'));
                }

                try
                {
                    engineParams = AlgorithmParameters.getInstance(name, BouncyCastleProvider.PROVIDER_NAME);
                    engineParams.init(ivParam.getIV());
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

    public func engineSetMode(mode: String) {
    let modeName: String = Strings.toUpperCase(mode)
    if (modeName == "ECB")        {
            ivLength = 0;
            cipher = new PaddedBufferedBlockCipher(cipher.getUnderlyingCipher()) {
    }
    else if (modeName == "CBC")        {
            ivLength = cipher.getUnderlyingCipher().getBlockSize();
            cipher = new PaddedBufferedBlockCipher(
                            new CBCBlockCipher(cipher.getUnderlyingCipher()));
        }
    else if (modeName.startsWith("OFB"))        {
            ivLength = cipher.getUnderlyingCipher().getBlockSize();
            if (modeName.size != 3)
            {
                int wordSize = Int64.parse(modeName.slice(3));

                cipher = new PaddedBufferedBlockCipher(
                                new OFBBlockCipher(cipher.getUnderlyingCipher(), wordSize));
            }
            else
            {
                cipher = new PaddedBufferedBlockCipher(
                        new OFBBlockCipher(cipher.getUnderlyingCipher(), 8 * cipher.getBlockSize()));
            }
        }
    else if (modeName.startsWith("CFB"))        {
            ivLength = cipher.getUnderlyingCipher().getBlockSize();
            if (modeName.size != 3)
            {
                int wordSize = Int64.parse(modeName.slice(3));

                cipher = new PaddedBufferedBlockCipher(
                                new CFBBlockCipher(cipher.getUnderlyingCipher(), wordSize));
            }
            else
            {
                cipher = new PaddedBufferedBlockCipher(
                        new CFBBlockCipher(cipher.getUnderlyingCipher(), 8 * cipher.getBlockSize()));
            }
        }
    else        {
            throw new IllegalArgumentException("can't support mode " + mode);
        }
    }

    public func engineSetPadding(padding: String) {
    let paddingName: String = Strings.toUpperCase(padding)
    if (paddingName == "NOPADDING")        {
            cipher = new BufferedBlockCipher(cipher.getUnderlyingCipher()) {
    }
    else if (paddingName == "PKCS5PADDING" || paddingName == "PKCS7PADDING" || paddingName == "ISO10126PADDING")        {
            cipher = new PaddedBufferedBlockCipher(cipher.getUnderlyingCipher());
        }
    else if (paddingName == "WITHCTS")        {
            cipher = new CTSBlockCipher(cipher.getUnderlyingCipher());
        }
    else        {
            throw new NoSuchPaddingException("Padding " + padding + " unknown.");
        }
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameterSpec, random: SecureRandom) {
    var param: CipherParameters
    //
    //
    // a note on iv's - if ivLength is zero the IV gets ignored (we don't use it).
    //
    use it).      //        if (key instanceof BCPBEKey)        {
            param = BrokenPBE.Util.makePBEParameters((BCPBEKey)key, params, pbeType, pbeHash,
                        cipher.getUnderlyingCipher().getAlgorithmName(), pbeKeySize, pbeIvSize);

            if (pbeIvSize != 0)
            {
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (params == null)        {
            param = new KeyParameter(key.getEncoded());
        }
    else if (params instanceof IvParameterSpec)        {
            if (ivLength != 0)
            {
                param = new ParametersWithIV(new KeyParameter(key.getEncoded()), ((IvParameterSpec)params).getIV());
                ivParam = (ParametersWithIV)param;
            }
            else
            {
                param = new KeyParameter(key.getEncoded());
            }
        }
    else if (params instanceof RC2ParameterSpec)        {
            RC2ParameterSpec    rc2Param = (RC2ParameterSpec)params;

            param = new RC2Parameters(key.getEncoded(), ((RC2ParameterSpec)params).getEffectiveKeyBits());

            if (rc2Param.getIV() != null && ivLength != 0)
            {
                param = new ParametersWithIV(param, rc2Param.getIV());
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (params instanceof RC5ParameterSpec)        {
            RC5ParameterSpec    rc5Param = (RC5ParameterSpec)params;

            param = new RC5Parameters(key.getEncoded(), ((RC5ParameterSpec)params).getRounds());
            if (rc5Param.getWordSize() != 32)
            {
                throw new IllegalArgumentException("can only accept RC5 word size 32 (at the moment...)");
            }
            if ((rc5Param.getIV() != null) && (ivLength != 0))
            {
                param = new ParametersWithIV(param, rc5Param.getIV());
                ivParam = (ParametersWithIV)param;
            }
        }
    else        {
            throw new InvalidAlgorithmParameterException("unknown parameter type.");
        }
    if ((ivLength != 0) && !(param instanceof ParametersWithIV))        {
            if (random == null)
            {
                random = CryptoServicesRegistrar.getSecureRandom();
            }

            if ((opmode == Cipher.ENCRYPT_MODE) || (opmode == Cipher.WRAP_MODE))
            {
                byte[]  iv = new byte[ivLength];

                random.nextBytes(iv);
                param = new ParametersWithIV(param, iv);
                ivParam = (ParametersWithIV)param;
            }
            else
            {
                throw new InvalidAlgorithmParameterException("no IV set when one expected") {
        ;
            }
    }
    match (opmode)        {
        case Cipher.ENCRYPT_MODE:
        case Cipher.WRAP_MODE:
            cipher.init(true, param);
            break;
        case Cipher.DECRYPT_MODE:
        case Cipher.UNWRAP_MODE:
            cipher.init(false, param);
            break;
        default:
            throw new IllegalArgumentException("unknown opmode: " + opmode) {
    }
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    let length: Int64 = cipher.getUpdateOutputSize(inputLen)
    if (length > 0)        {
                byte[]  out = new byte[length];

                cipher.processBytes(input, inputOffset, inputLen, out, 0) {
        ;
                return out
    }
    cipher.processBytes(input, inputOffset, inputLen, null, 0)
    return null
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    let len: Int64 = 0
    let tmp: Array<Int8> = Array<Int8>(engineGetOutputSize(inputLen))
    if (inputLen != 0)        {
            len = cipher.processBytes(input, inputOffset, inputLen, tmp, 0) {
    }
    try        {
            len += cipher.doFinal(tmp, len);
        }
    catch (DataLengthException e)        {
            throw SecurityExceptions.illegalBlockSizeException(e.getMessage(), e);
        }
    catch (InvalidCipherTextException e)        {
            throw SecurityExceptions.badPaddingException(e.getMessage(), e);
        }
    let out: Array<Int8> = Array<Int8>(len)
    Array::copyOf(tmp,  len)
    return out
    }

    public func engineWrap(key: Key): Array<Int8> {
    let encoded: Array<Int8> = key.getEncoded()
    if (encoded == null)        {
            throw new InvalidKeyException("Cannot wrap key, null encoding.") {
    }
    try        {
            return engineDoFinal(encoded, 0, encoded.size);
        }
    catch (BadPaddingException e)        {
            throw SecurityExceptions.illegalBlockSizeException(e.getMessage(), e);
        }
    }

    public func engineUnwrap(wrappedKey: Array<Int8>, wrappedKeyAlgorithm: String, wrappedKeyType: Int64): Key {
    var encoded: Array<Int8>? = null
    try        {
            encoded = engineDoFinal(wrappedKey, 0, wrappedKey.size);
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
    else        {
            try
            {
                KeyFactory kf = KeyFactory.getInstance(wrappedKeyAlgorithm, BouncyCastleProvider.PROVIDER_NAME);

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
            catch (NoSuchAlgorithmException e)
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

}