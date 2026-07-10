// IESCipher.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.IESCipher
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::KeyEncoder
use bouncycastle::crypto::agreement::ECDHBasicAgreement
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::IESEngine
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::generators::EphemeralKeyPairGenerator
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::IESWithCipherParameters
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::parsers::ECIESPublicKeyParser
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::jcajce::provider::asymmetric::util::BaseCipherSpi
use bouncycastle::jcajce::provider::asymmetric::util::IESUtil
use bouncycastle::jcajce::provider::util::BadBlockException
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::interfaces::ECKey
use bouncycastle::jce::interfaces::IESKey
use bouncycastle::jce::spec::IESParameterSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use std::io
use std::security

interface IESCipher {

    public func engineGetBlockSize(): Int64 {
    let cipher: BufferedBlockCipher = engine.getCipher()
    return (if(cipher == null) { 0 } else { cipher.getBlockSize() })
    }

    public func engineGetKeySize(key: Key): Int64 {
    if (key instanceof ECKey)        {
            return ((ECKey)key).getParameters().getCurve().getFieldSize() {
    }
    else        {
            throw new IllegalArgumentException("not an EC key");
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
            ECCurve c = ((ECKeyParameters)key).getParameters().getCurve();
            int feSize = (c.getFieldSize() + 7) {
        / 8; 
            len2 = 1 + 2 * feSize
    }
    else        {
            len2 = 0;
        }
    let inLen: Int64 = buffer.size + inputLen
    if (engine.getCipher() == null)        {
            if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE) {
        len3 = inLen - len1 - len2
    }
    else {
        len3 = inLen;
            }
    }
    else if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)        {
            len3 = engine.getCipher().getOutputSize(inLen);
        }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            len3 = engine.getCipher().getOutputSize(inLen - len1 - len2);
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
        }
    if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE) {
        return len1 + len2 + len3
    }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            return len3;
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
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
    final byte[] in = buffer.toByteArray()
    buffer.reset()
    // Convert parameters for use in IESEngine
    IESEngine        CipherParameters params = new IESWithCipherParameters(engineSpec.getDerivationV(),            engineSpec.getEncodingV(),            engineSpec.getMacKeySize(),            engineSpec.getCipherKeySize())
    let engineSpecNonce: Array<Int8> = engineSpec.getNonce()
    if (engineSpecNonce != null)        {
            params = new ParametersWithIV(params, engineSpecNonce) {
    }
    final ECDomainParameters ecParams = ((ECKeyParameters)key).getParameters()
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
            ECKeyPairGenerator gen = new ECKeyPairGenerator();
            gen.init(new ECKeyGenerationParameters(ecParams, random));

            final boolean usePointCompression = engineSpec.getPointCompression();
            EphemeralKeyPairGenerator kGen = new EphemeralKeyPairGenerator(gen, new KeyEncoder()
            {
                public byte[] getEncoded(AsymmetricKeyParameter keyParameter)
                {
                    return ((ECPublicKeyParameters)keyParameter).getQ().getEncoded(usePointCompression);
                }
            });

            // Encrypt the buffer
            try
            {
                engine.init(key, params, kGen);

                return engine.processBlock(in, 0, in.size);
            }
            catch (final Exception e)
            {
                throw new BadBlockException("unable to process block", e) {
        ;
            }
    }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            // Decrypt the buffer
            try
            {
                engine.init(key, params, new ECIESPublicKeyParser(ecParams));

                return engine.processBlock(in, 0, in.size);
            }
            catch (InvalidCipherTextException e)
            {
                throw new BadBlockException("unable to process block", e);
            }
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
        }
    }

    public func getEncoded(keyParameter: AsymmetricKeyParameter): Array<Int8> {
    return ((ECPublicKeyParameters)keyParameter).getQ().getEncoded(usePointCompression)
    }

}