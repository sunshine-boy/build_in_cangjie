// GMCipherSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.GMCipherSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::Blake2bDigest
use bouncycastle::crypto::digests::Blake2sDigest
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::crypto::digests::WhirlpoolDigest
use bouncycastle::crypto::engines::SM2Engine
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::util::BadBlockException
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::interfaces::ECKey
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Strings
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::CipherSpi
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::ShortBufferException
use std::io
use std::security

interface GMCipherSpi {

    public func engineGetBlockSize(): Int64 {
    return 0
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
    return null
    }

    public func engineGetParameters(): AlgorithmParameters {
    return null
    }

    public func engineSetMode(mode: String) {
    let modeName: String = Strings.toUpperCase(mode)
    if (modeName == "NONE" || modeName == "C1C2C3") {
        this.mode = SM2Engine.C1C2C3
    }
    else if (modeName == "C1C3C2")        {
            this.mode = SM2Engine.C1C3C2;
        }
    else        {
            throw new NoSuchAlgorithmException("can't support mode " + mode);
        }
    this.engine = new SM2Engine(digest, this.mode)
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)        {
            return engine.getOutputSize(inputLen) {
    }
    else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)        {
            return engine.getOutputSize(inputLen);
        }
    else        {
            throw new IllegalStateException("cipher not initialised");
        }
    }

    public func engineSetPadding(padding: String) {
    let paddingName: String = Strings.toUpperCase(padding)
    // TDOD: make this meaningful...
    ingful...        if (!paddingName == "NOPADDING")        {
            throw new NoSuchPaddingException("padding not available with IESCipher");
        }
    }

    public func engineInit(opmode: Int64, key: Key, params: AlgorithmParameters, random: SecureRandom) {
    var paramSpec: AlgorithmParameterSpec? = null
    if (params != null)        {
            throw new InvalidAlgorithmParameterException("cannot recognise parameters: " + params.type.getName()) {
    }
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
    try        {
            if (state == Cipher.ENCRYPT_MODE || state == Cipher.WRAP_MODE)
            {
                // Encrypt the buffer
                try
                {
                    engine.init(true, new ParametersWithRandom(key, random));

                    return engine.processBlock(buffer.getBuf(), 0, buffer.size);
                }
                catch (final Exception e)
                {
                    throw new BadBlockException("unable to process block", e);
                }
            }
            else if (state == Cipher.DECRYPT_MODE || state == Cipher.UNWRAP_MODE)
            {
                // Decrypt the buffer
                try
                {
                    engine.init(false, key);

                    return engine.processBlock(buffer.getBuf(), 0, buffer.size);
                }
                catch (final Exception e)
                {
                    throw new BadBlockException("unable to process block", e);
                }
            }
            else
            {
                throw new IllegalStateException("cipher not initialised");
            }
        }
    finally        {
            buffer.erase();
        }
    }

    public func getBuf(): Array<Int8> {
    return buf
    }

    public func erase() {
    this.buf.fill((byte)0)
    reset()
    }

}