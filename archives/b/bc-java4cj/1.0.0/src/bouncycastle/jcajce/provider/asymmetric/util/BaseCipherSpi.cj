// BaseCipherSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.BaseCipherSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::jcajce::provider::util::SecurityExceptions
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use javax::crypto::BadPaddingException
use javax::crypto::Cipher
use javax::crypto::CipherSpi
use javax::crypto::IllegalBlockSizeException
use javax::crypto::NoSuchPaddingException
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use javax::crypto::spec::RC5ParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::io
use std::security

class BaseCipherSpi {

    public func engineGetBlockSize(): Int64 {
    return 0
    }

    public func engineGetIV(): Array<Int8> {
    return null
    }

    public func engineGetKeySize(key: Key): Int64 {
    return key.getEncoded().length
    }

    public func engineGetOutputSize(inputLen: Int64): Int64 {
    return -1
    }

    public func engineGetParameters(): AlgorithmParameters {
    return null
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
    catch (final BadPaddingException e)        {
            throw new InvalidKeyException("unable to unwrap")
            {
                public synchronized Throwable getCause()
                {
                    return e;
                }
            };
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
            catch (NoSuchAlgorithmException e)
            {
                throw new InvalidKeyException("Unknown key type " + e.getMessage());
            }
            catch (InvalidKeySpecException e)
            {
                throw new InvalidKeyException("Unknown key type " + e.getMessage());
            }
            catch (NoSuchProviderException e)
            {
                throw new InvalidKeyException("Unknown key type " + e.getMessage());
            }

            throw new InvalidKeyException("Unknown key type " + wrappedKeyType);
        }
    }

    public func getCause(): Error {
    return e
    }

    public func getBuf(): Array<Int8> {
    return buf
    }

    public func erase() {
    this.buf.fill((byte)0)
    reset()
    }

}