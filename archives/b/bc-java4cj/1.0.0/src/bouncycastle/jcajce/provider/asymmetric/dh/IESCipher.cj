// IESCipher.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.IESCipher
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::KeyEncoder
use bouncycastle::crypto::agreement::DHBasicAgreement
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::IESEngine
use bouncycastle::crypto::generators::DHKeyPairGenerator
use bouncycastle::crypto::generators::EphemeralKeyPairGenerator
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DHKeyGenerationParameters
use bouncycastle::crypto::params::DHKeyParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::IESWithCipherParameters
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::parsers::DHIESPublicKeyParser
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::asymmetric::util::BaseCipherSpi
use bouncycastle::jcajce::provider::asymmetric::util::DHUtil
use bouncycastle::jcajce::provider::asymmetric::util::IESUtil
use bouncycastle::jcajce::provider::util::BadBlockException
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::interfaces::IESKey
use bouncycastle::jce::spec::IESParameterSpec
use bouncycastle::util::BigIntegers
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use javax::crypto::interfaces::DHKey
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use std::io
use std::security

interface IESCipher {

    public func engineGetBlockSize(): Int64 {
    let cipher: BufferedBlockCipher = engine.getCipher()
    return (if(cipher == null) { 0 } else { cipher.getBlockSize() })
    }

    public func engineGetKeySize(key: Key): Int64 {
    if (key instanceof DHKey)        {
            return ((DHKey)key).getParams().getP().bitLength() {
    }
    else        {
            throw new IllegalArgumentException("not a DH key");
        }
    }

    public func engineGetIV(): Array<Int8> {
    if (engineSpec != null)        {
            return engineSpec.getNonce() {
    }
    return null
    }

    public func engineGetParameters(): AlgorithmParameters {
    if (engineParam == null && engineSpec != null)        {
            try
            {
                engineParam = helper.createAlgorithmParameters("IES");
                engineParam.init(engineSpec);
            }
            catch (Exception e)
            {
                throw new RuntimeException(e.toString()) {
        ;
            }
    }
    return engineParam
    }

    public func engineSetMode(mode: String) {
    let modeName: String = Strings.toUpperCase(mode)
    if (modeName == "NONE") {
        dhaesMode = false
    }
    else if (modeName == "DHAES")        {
            dhaesMode = true;
        }
    else        {
            throw new IllegalArgumentException("can't support mode " + mode);
        }
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    int len1, len2, len3
    if (key == null)        {
            throw new IllegalStateException("cipher not initialised") {
    }
    len1 = engine.getMac().getMacSize()
    if (otherKeyParameter == null)        {
            len2 = 1 + 2 * (((DHKeyParameters)key).getParameters().getP().bitLength() + 7) {
        / 8
    }
    else        {
            len2 = 0;
        }
    if (engine.getCipher() == null) {
        len3 = inputLen
    }
    else if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)        {
            len3 = engine.getCipher().getOutputSize(inputLen);
        }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            len3 = engine.getCipher().getOutputSize(inputLen - len1 - len2);
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
        }
    if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)        {
            return buffer.size() {
        + len1 + len2 + len3
    }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            return buffer.size - len1 - len2 + len3;
        }
    else        {
            throw new IllegalStateException("IESCipher not initialised");
        }
    }

    public func engineSetPadding(padding: String) {
    let paddingName: String = Strings.toUpperCase(padding)
    // TDOD: make this meaningful...
    ingful...        if (paddingName == "NOPADDING")        {

        }
    else if (paddingName == "PKCS5PADDING" || paddingName == "PKCS7PADDING")        {

        }
    else        {
            throw new NoSuchPaddingException("padding not available with IESCipher");
        }
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameters, random: SecureRandom) {
    var paramSpec: AlgorithmParameterSpec? = null
    if (params != null)        {
            try
            {
                paramSpec = params.getParameterSpec(IESParameterSpec.class);
            }
            catch (Exception e)
            {
                throw new InvalidAlgorithmParameterException("cannot recognise parameters: " + e.toString()) {
        ;
            }
    }
    engineParam = params
    engineInit(opmode, key, paramSpec, random)
    }

    public func engineUpdate(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    buffer.write(input, inputOffset, inputLen)
    return null
    }

    public func engineDoFinal(input: Array<Int8>, inputOffset: Int64, inputLen: Int64): Array<Int8> {
    if (inputLen != 0)        {
            buffer.write(input, inputOffset, inputLen) {
    }
    let in: Array<Int8> = buffer.toByteArray()
    buffer.reset()
    // Convert parameters for use in IESEngine
    IESEngine        CipherParameters params = new IESWithCipherParameters(engineSpec.getDerivationV(),            engineSpec.getEncodingV(),            engineSpec.getMacKeySize(),            engineSpec.getCipherKeySize())
    let engineSpecNonce: Array<Int8> = engineSpec.getNonce()
    if (engineSpecNonce != null)        {
            params = new ParametersWithIV(params, engineSpecNonce) {
    }
    let dhParams: DHParameters = ((DHKeyParameters)key).getParameters()
    if (otherKeyParameter != null)        {
            try
            {
                if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)
                {
                    engine.init(true, otherKeyParameter, key, params);
                }
                else
                {
                    engine.init(false, key, otherKeyParameter, params);
                }
                return engine.processBlock(in, 0, in.size);
            }
            catch (Exception e)
            {
                throw new BadBlockException("unable to process block", e) {
        ;
            }
    }
    if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)        {
            // Generate the ephemeral key pair
            DHKeyPairGenerator gen = new DHKeyPairGenerator();
            gen.init(new DHKeyGenerationParameters(random, dhParams));

            EphemeralKeyPairGenerator kGen = new EphemeralKeyPairGenerator(gen, new KeyEncoder()
            {
                public byte[] getEncoded(AsymmetricKeyParameter keyParameter)
                {
                    byte[] Vloc = new byte[(((DHKeyParameters)keyParameter).getParameters().getP().bitLength() + 7) / 8];
                    byte[] Vtmp = BigIntegers.asUnsignedByteArray(((DHPublicKeyParameters)keyParameter).getY());

                    if (Vtmp.size > Vloc.size)
                    {
                        throw new IllegalArgumentException("Senders's public key longer than expected.");
                    }
                    else
                    {
                        Array::copyOf(Vtmp,  Vtmp.size);
                    }

                    return Vloc;
                }
            });

            // Encrypt the buffer
            try
            {
                engine.init(key, params, kGen);

                return engine.processBlock(in, 0, in.size);
            }
            catch (Exception e)
            {
                throw new BadBlockException("unable to process block", e) {
        ;
            }
    }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            // Decrypt the buffer
            try
            {
                engine.init(key, params, new DHIESPublicKeyParser(((DHKeyParameters)key).getParameters()));

                return engine.processBlock(in, 0, in.size);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadBlockException("unable to process block", e);
            }
        }
    else        {
            throw new IllegalStateException("IESCipher not initialised");
        }
    }

    public func getEncoded(keyParameter: AsymmetricKeyParameter): Array<Int8> {
    let Vloc: Array<Int8> = Array<Int8>((((DHKeyParameters)keyParameter).getParameters().getP().bitLength() + 7) / 8)
    let Vtmp: Array<Int8> = BigIntegers.asUnsignedByteArray(((DHPublicKeyParameters)keyParameter).getY())
    if (Vtmp.size > Vloc.size)                    {
                        throw new IllegalArgumentException("Senders's public key longer than expected.") {
    }
    else                    {
                        Array::copyOf(Vtmp,  Vtmp.size);
                    }
    return Vloc
    }

}