// CipherSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.CipherSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::encodings::ISO9796d1Encoding
use bouncycastle::crypto::encodings::OAEPEncoding
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::engines::ElGamalEngine
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::jcajce::provider::asymmetric::util::BaseCipherSpi
use bouncycastle::jcajce::provider::util::BadBlockException
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::interfaces::ElGamalKey
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use javax::crypto::interfaces::DHKey
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use std::security

interface CipherSpi {

    public func engineGetBlockSize(): Int64 {
    return cipher.getInputBlockSize()
    }

    public func engineGetKeySize(key: Key): Int64 {
    if (key instanceof ElGamalKey)        {
            ElGamalKey   k = (ElGamalKey)key;

            return k.getParameters().getP().bitLength() {
    }
    else if (key instanceof DHKey)        {
            DHKey   k = (DHKey)key;

            return k.getParams().getP().bitLength();
        }
    throw Error("not an ElGamal key!")
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return cipher.getOutputBlockSize()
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
    throw NoSuchAlgorithmException("can't support mode " + mode)
    }

    public func engineSetPadding(padding: String) {
    let pad: String = Strings.toUpperCase(padding)
    if (pad == "NOPADDING")        {
            cipher = new ElGamalEngine() {
    }
    else if (pad == "PKCS1PADDING")        {
            cipher = new PKCS1Encoding(new ElGamalEngine());
        }
    else if (pad == "ISO9796-1PADDING")        {
            cipher = new ISO9796d1Encoding(new ElGamalEngine());
        }
    else if (pad == "OAEPPADDING")        {
            cipher = new OAEPEncoding(new ElGamalEngine());
        }
    else if (pad == "OAEPWITHSHA1ANDMGF1PADDING")        {
            cipher = new OAEPEncoding(new ElGamalEngine());
        }
    else        {
            throw new NoSuchPaddingException(padding + " unavailable with ElGamal.");
        }
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameterSpec, random: SecureRandom) {
    var param: CipherParameters
    if (key instanceof DHPublicKey)        {
            param = ElGamalUtil.generatePublicKeyParameter((PublicKey)key) {
    }
    else if (key instanceof DHPrivateKey)        {
            param = ElGamalUtil.generatePrivateKeyParameter((PrivateKey)key);
        }
    else        {
            throw new InvalidKeyException("unknown key type passed to ElGamal");
        }
    if (params != null)        {
            throw new InvalidAlgorithmParameterException("unknown parameter type.") {
    }
    if (random != null)        {
            param = new ParametersWithRandom(param, random) {
    }
    match (opmode)        {
        case javax.crypto.Cipher.ENCRYPT_MODE:
        case javax.crypto.Cipher.WRAP_MODE:
            cipher.init(true, param);
            break;
        case javax.crypto.Cipher.DECRYPT_MODE:
        case javax.crypto.Cipher.UNWRAP_MODE:
            cipher.init(false, param);
            break;
        default:
            throw new InvalidParameterException("unknown opmode " + opmode + " passed to ElGamal") {
    }
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    bOut.write(input, inputOffset, inputLen)
    return null
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (input != null)        {
            bOut.write(input, inputOffset, inputLen) {
    }
    if (cipher instanceof ElGamalEngine)        {
            if (bOut.size > cipher.getInputBlockSize() + 1)
            {
                throw new ArrayIndexOutOfBoundsException("too much data for ElGamal block") {
        ;
            }
    }
    else        {
            if (bOut.size > cipher.getInputBlockSize())
            {
                throw new ArrayIndexOutOfBoundsException("too much data for ElGamal block");
            }
        }
    return getOutput()
    }

    public func getOutput(): Array<Int8> {
    try        {
            return cipher.processBlock(bOut.getBuf(), 0, bOut.size);
        }
    catch (InvalidCipherTextException e)        {
            throw new BadBlockException("unable to decrypt block", e);
        }
    catch (ArrayIndexOutOfBoundsException e)        {
            throw new BadBlockException("unable to decrypt block", e);
        }
    finally        {
            bOut.erase();
        }
    }

}