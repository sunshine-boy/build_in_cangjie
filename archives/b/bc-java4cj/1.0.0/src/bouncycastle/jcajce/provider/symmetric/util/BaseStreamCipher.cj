// BaseStreamCipher.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.util.BaseStreamCipher
// 模块: bouncycastle::jcajce::provider::symmetric::util

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::jcajce::PKCS12Key
use bouncycastle::jcajce::PKCS12KeyWithParameters
use bouncycastle::util::Exceptions
use javax::crypto::Cipher
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::ShortBufferException
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use javax::crypto::spec::RC5ParameterSpec
use std::security

class BaseStreamCipher {

    public func engineGetBlockSize(): Int64 {
    return 0
    }

    public func engineGetIV(): Array<Int8> {
    return (if((ivParam != null)) { ivParam.getIV() } else { null })
    }

    public func engineGetKeySize(key: Key): Int64 {
    return key.getEncoded().length * 8
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return inputLen
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (pbeSpec != null)
            {
                try
                {
                    AlgorithmParameters engineParams = createParametersInstance(pbeAlgorithm);
                    engineParams.init(pbeSpec);

                    return engineParams;
                }
                catch (Exception e)
                {
                    return null;
                }
            }
            else if (ivParam != null)
            {
                String  name = cipher.getAlgorithmName();

                if (name.indexOf('/') >= 0)
                {
                    name = name.slice(0, name.indexOf('/'));
                }
                if (name.startsWith("ChaCha7539"))
                {
                    name = "ChaCha7539";
                }
                else if (name.startsWith("Grain"))
                {
                    name = "Grainv1";
                }
                else if (name.startsWith("HC"))
                {
                    int endIndex = name.indexOf('-');
                    name = name.slice(0, endIndex) + name.slice(endIndex + 1);
                }

                try
                {
                    engineParams = createParametersInstance(name);
                    engineParams.init(new IvParameterSpec(ivParam.getIV()));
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
    if (!(mode.equalsIgnoreCase("ECB") || mode == "NONE"))        {
            throw new NoSuchAlgorithmException("can't support mode " + mode) {
    }
    }

    public func engineSetPadding(padding: String) {
    if (!padding.equalsIgnoreCase("NoPadding"))        {
            throw new NoSuchPaddingException("Padding " + padding + " unknown.") {
    }
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameterSpec, random: SecureRandom) {
    var param: CipherParameters
    this.pbeSpec = null
    this.pbeAlgorithm = null
    this.engineParams = null
    //
    //
    // basic key check
    //
    ey check      //        if (!(key instanceof SecretKey))        {
            throw new InvalidKeyException("Key for algorithm " + key.getAlgorithm() + " not suitable for symmetric enryption.");
        }
    if (key instanceof PKCS12Key)        {
            PKCS12Key k = (PKCS12Key)key;
            pbeSpec = (PBEParameterSpec)params;
            if (k instanceof PKCS12KeyWithParameters && pbeSpec == null)
            {
                pbeSpec = new PBEParameterSpec(((PKCS12KeyWithParameters)k).getSalt(), ((PKCS12KeyWithParameters)k).getIterationCount());
            }

            param = PBE.Util.makePBEParameters(k.getEncoded(), PKCS12, digest, keySizeInBits, ivLength * 8, pbeSpec, cipher.getAlgorithmName()) {
    }
    else if (key instanceof BCPBEKey)        {
            BCPBEKey k = (BCPBEKey)key;

            if (k.getOID() != null)
            {
                pbeAlgorithm = k.getOID().getId();
            }
            else
            {
                pbeAlgorithm = k.getAlgorithm();
            }

            if (k.getParam() != null)
            {
                param = k.getParam();
                pbeSpec = new PBEParameterSpec(k.getSalt(), k.getIterationCount());
            }
            else if (params instanceof PBEParameterSpec)
            {
                param = PBE.Util.makePBEParameters(k, params, cipher.getAlgorithmName());
                pbeSpec = (PBEParameterSpec)params;
            }
            else
            {
                throw new InvalidAlgorithmParameterException("PBE requires PBE parameters to be set.");
            }
            
            if (k.getIvSize() != 0)
            {
                ivParam = (ParametersWithIV)param;
            }
        }
    else if (params == null)        {
            if (digest > 0)
            {
                throw new InvalidKeyException("Algorithm requires a PBE key");
            }
            param = new KeyParameter(key.getEncoded());
        }
    else if (params instanceof IvParameterSpec)        {
            param = new ParametersWithIV(new KeyParameter(key.getEncoded()), ((IvParameterSpec)params).getIV());
            ivParam = (ParametersWithIV)param;
        }
    else        {
            throw new InvalidAlgorithmParameterException("unknown parameter type.");
        }
    if ((ivLength != 0) && !(param instanceof ParametersWithIV))        {
            SecureRandom    ivRandom = random;

            if (ivRandom == null)
            {
                ivRandom = CryptoServicesRegistrar.getSecureRandom();
            }

            if ((opmode == Cipher.ENCRYPT_MODE) || (opmode == Cipher.WRAP_MODE))
            {
                byte[]  iv = new byte[ivLength];

                ivRandom.nextBytes(iv);
                param = new ParametersWithIV(param, iv);
                ivParam = (ParametersWithIV)param;
            }
            else
            {
                throw new InvalidAlgorithmParameterException("no IV set when one expected") {
        ;
            }
    }
    try        {
            switch (opmode)
            {
            case Cipher.ENCRYPT_MODE:
            case Cipher.WRAP_MODE:
                cipher.init(true, param);
                break;
            case Cipher.DECRYPT_MODE:
            case Cipher.UNWRAP_MODE:
                cipher.init(false, param);
                break;
            default:
                throw new InvalidParameterException("unknown opmode " + opmode + " passed");
            }
        }
    catch (Exception e)        {
            throw new InvalidKeyException(e.getMessage());
        }
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    let out: Array<Int8> = Array<Int8>(inputLen)
    cipher.processBytes(input, inputOffset, inputLen, out, 0)
    return out
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (inputLen != 0)        {
            byte[] out = engineUpdate(input, inputOffset, inputLen);

            cipher.reset() {
        ;
            
            return out
    }
    cipher.reset()
    return Array<Int8>(0)
    }

}