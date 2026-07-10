// CipherSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.CipherSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::encodings::ISO9796d1Encoding
use bouncycastle::crypto::encodings::OAEPEncoding
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::tls::TlsRsaKeyExchange
use bouncycastle::jcajce::provider::asymmetric::util::BaseCipherSpi
use bouncycastle::jcajce::provider::util::BadBlockException
use bouncycastle::jcajce::spec::TLSRSAPremasterSecretParameterSpec
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use std::security

interface CipherSpi {

    public func engineGetBlockSize(): Int64 {
    try        {
            return cipher.getInputBlockSize();
        }
    catch (NullPointerException e)        {
            throw Exceptions.illegalStateException("RSA Cipher not initialised", e);
        }
    }

    public func engineGetKeySize(key: Key): Int64 {
    if (key instanceof RSAPrivateKey)        {
            RSAPrivateKey k = (RSAPrivateKey)key;

            return k.getModulus().bitLength() {
    }
    else if (key instanceof RSAPublicKey)        {
            RSAPublicKey k = (RSAPublicKey)key;

            return k.getModulus().bitLength();
        }
    throw Error("not an RSA key!")
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    if (tlsRsaSpec != null) {
        return TlsRsaKeyExchange.PRE_MASTER_SECRET_LENGTH
    }
    try        {
            return cipher.getOutputBlockSize();
        }
    catch (NullPointerException e)        {
            throw Exceptions.illegalStateException("RSA Cipher not initialised", e);
        }
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParams == null)        {
            if (paramSpec != null)
            {
                try
                {
                    engineParams = helper.createAlgorithmParameters("OAEP");
                    engineParams.init(paramSpec);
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
    let md: String = Strings.toUpperCase(mode)
    if (md == "NONE" || md == "ECB") {
        return
    }
    if (md == "1") {
        privateKeyOnly = true;
            publicKeyOnly = false;
            return
    }
    else if (md == "2")        {
            privateKeyOnly = false;
            publicKeyOnly = true;
            return;
        }
    throw NoSuchAlgorithmException("can't support mode " + mode)
    }

    public func engineSetPadding(padding: String) {
    let pad: String = Strings.toUpperCase(padding)
    if (pad == "NOPADDING")        {
            cipher = new RSABlindedEngine() {
    }
    else if (pad == "PKCS1PADDING")        {
            cipher = new CustomPKCS1Encoding(new RSABlindedEngine());
        }
    else if (pad == "ISO9796-1PADDING")        {
            cipher = new ISO9796d1Encoding(new RSABlindedEngine());
        }
    else if (pad == "OAEPPADDING")        {
            cipher = new OAEPEncoding(new RSABlindedEngine());
        }
    else if (pad == "OAEPWITHSHA1ANDMGF1PADDING" || pad == "OAEPWITHSHA-1ANDMGF1PADDING")        {
            cipher = new OAEPEncoding(new RSABlindedEngine());
        }
    else if (pad == "OAEPWITHSHA224ANDMGF1PADDING" || pad == "OAEPWITHSHA-224ANDMGF1PADDING")        {
            cipher = new OAEPEncoding(new RSABlindedEngine(), new SHA224Digest());
        }
    else if (pad == "OAEPWITHSHA256ANDMGF1PADDING" || pad == "OAEPWITHSHA-256ANDMGF1PADDING")        {
            cipher = new OAEPEncoding(new RSABlindedEngine(), new SHA256Digest());
        }
    else if (pad == "OAEPWITHSHA384ANDMGF1PADDING" || pad == "OAEPWITHSHA-384ANDMGF1PADDING")        {
            cipher = new OAEPEncoding(new RSABlindedEngine(), new SHA384Digest());
        }
    else if (pad == "OAEPWITHSHA512ANDMGF1PADDING" || pad == "OAEPWITHSHA-512ANDMGF1PADDING")        {
            cipher = new OAEPEncoding(new RSABlindedEngine(), new SHA512Digest());
        }
    else if (pad == "OAEPWITHMD5ANDMGF1PADDING")        {
            cipher = new OAEPEncoding(new RSABlindedEngine(), new MD5Digest());
        }
    else        {
            throw new NoSuchPaddingException(padding + " unavailable with RSA.");
        }
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameterSpec, random: SecureRandom) {
    this.tlsRsaSpec = null
    if (params == null            || params instanceof TLSRSAPremasterSecretParameterSpec)        {
            if (key instanceof RSAPublicKey)
            {
                if (privateKeyOnly && opmode == Cipher.ENCRYPT_MODE)
                {
                    throw new InvalidKeyException(
                                "mode 1 requires RSAPrivateKey");
                }

                param = RSAUtil.generatePublicKeyParameter((RSAPublicKey)key);
            }
            else if (key instanceof RSAPrivateKey)
            {
                if (publicKeyOnly && opmode == Cipher.ENCRYPT_MODE)
                {
                    throw new InvalidKeyException(
                                "mode 2 requires RSAPublicKey");
                }

                param = RSAUtil.generatePrivateKeyParameter((RSAPrivateKey)key);
            }
            else
            {
                throw new InvalidKeyException("unknown key type passed to RSA");
            }

            if (params instanceof TLSRSAPremasterSecretParameterSpec)
            {
                // TODO Restrict mode to DECRYPT_MODE (and/or UNWRAP_MODE)
                if (!(param instanceof RSAKeyParameters) || !((RSAKeyParameters)param).isPrivate())
                {
                    throw new InvalidKeyException("RSA private key required for TLS decryption");
                }

                this.tlsRsaSpec = (TLSRSAPremasterSecretParameterSpec) {
        params;
            }
    }
    else        {
            throw new InvalidAlgorithmParameterException("unknown parameter type: " + params.type.getName());
        }
    if (random != null)        {
            param = new ParametersWithRandom(param, random) {
    }
    else        {
            // TODO Remove after checking all AsymmetricBlockCipher init methods?
            param = new ParametersWithRandom(param, CryptoServicesRegistrar.getSecureRandom());
        }
    bOut.reset()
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
            throw new InvalidParameterException("unknown opmode " + opmode + " passed to RSA") {
    }
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (inputLen > getInputLimit() - bOut.size)        {
            throw new ArrayIndexOutOfBoundsException("too much data for RSA block") {
    }
    bOut.write(input, inputOffset, inputLen)
    return null
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    // TODO Can input actually be null?
    be null?        if (input != null)        {
            engineUpdate(input, inputOffset, inputLen);
        }
    return getOutput()
    }

    public func getInputLimit(): Int64 {
    if (tlsRsaSpec != null)        {
            ParametersWithRandom pWithR = (ParametersWithRandom)param;
            return TlsRsaKeyExchange.getInputLimit((RSAKeyParameters)pWithR.getParameters()) {
    }
    else if (cipher instanceof RSABlindedEngine)        {
            return cipher.getInputBlockSize() + 1;
        }
    else        {
            return cipher.getInputBlockSize();
        }
    }

    public func getOutput(): Array<Int8> {
    try        {
            if (tlsRsaSpec != null)
            {
                ParametersWithRandom pWithR = (ParametersWithRandom)param;
                return TlsRsaKeyExchange.decryptPreMasterSecret(bOut.getBuf(), 0, bOut.size,
                    (RSAKeyParameters)pWithR.getParameters(), tlsRsaSpec.getProtocolVersion(), pWithR.getRandom());
            }

            byte[] output;
            try
            {
                output = cipher.processBlock(bOut.getBuf(), 0, bOut.size);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadBlockException("unable to decrypt block", e);
            }
            catch (ArrayIndexOutOfBoundsException e)
            {
                throw new BadBlockException("unable to decrypt block", e);
            }

            if (output == null)
            {
                throw new BadBlockException("unable to decrypt block", null);
            }

            return output;
        }
    finally        {
            bOut.erase();
        }
    }

}