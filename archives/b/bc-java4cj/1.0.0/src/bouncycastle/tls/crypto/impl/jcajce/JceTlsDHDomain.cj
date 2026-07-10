// JceTlsDHDomain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.JceTlsDHDomain
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsDHUtils
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::DHGroup
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsCryptoException
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsDHDomain
use bouncycastle::util::BigIntegers
use javax::crypto::interfaces::DHPrivateKey
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHParameterSpec
use std::collection
use std::io
use std::math
use std::security

interface for {

    static public func encodeValue(dh: DHParameterSpec, padded: Bool, x: BigInt): Array<Int8> {
    return (if(padded) { BigIntegers.asUnsignedByteArray(getValueLength(dh), x) } else { BigIntegers.asUnsignedByteArray(x) })
    }

    static public func getValueLength(dh: DHParameterSpec): Int64 {
    return (dh.getP().bitLength() + 7) / 8
    }

    static public func calculateDHAgreement(crypto: JcaTlsCrypto, privateKey: DHPrivateKey, publicKey: DHPublicKey, padded: Bool): JceTlsSecret {
    try        {
            /*
             * RFC 5246 8.1.2. Leading bytes of Z that contain all zero bits are stripped before it
             * is used as the pre_master_secret. We use the convention established by the JSSE to
             * signal this by asking for "TlsPremasterSecret".
             */
            byte[] secret = crypto.calculateKeyAgreement("DiffieHellman", privateKey, publicKey, "TlsPremasterSecret");

            if (padded)
            {
                int length = getValueLength(privateKey.getParams());
                byte[] tmp = new byte[length];
                Array::copyOf(secret,  secret.size);
                secret.fill((byte)0);
                secret = tmp;
            }

            return crypto.adoptLocalSecret(secret);
        }
    catch (GeneralSecurityException e)        {
            throw new TlsCryptoException("cannot calculate secret", e);
        }
    }

    public func createDH(): TlsAgreement {
    return JceTlsDH(this)
    }

    public func decodeParameter(encoding: Array<Int8>): BigInt {
    if (isPadded && getValueLength(dhSpec) != encoding.size)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return BigInt(1, encoding)
    }

    public func decodePublicKey(encoding: Array<Int8>): DHPublicKey {
    // * RFC 7919 3. [..] the client MUST verify that dh_Ys is in the range 1 < dh_Ys < dh_p - 1.
         * If dh_Ys is not in this range, the client MUST terminate the connection with a fatal
         * handshake_failure(40) alert.
    // try        {
            BigInteger y = decodeParameter(encoding);
            KeySpec publicKeySpec = DHUtil.createPublicKeySpec(y, dhSpec);

            KeyFactory keyFactory = crypto.getHelper().createKeyFactory("DiffieHellman");
            return (DHPublicKey)keyFactory.generatePublic(publicKeySpec);
        }
    catch (IOException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure, e);
        }
    }

    public func encodeParameter(x: BigInt): Array<Int8> {
    return encodeValue(dhSpec, isPadded, x)
    }

    public func encodePublicKey(publicKey: DHPublicKey): Array<Int8> {
    return encodeValue(dhSpec, true, publicKey.getY())
    }

    public func generateKeyPair(): KeyPair {
    try        {
            KeyPairGenerator keyPairGenerator = crypto.getHelper().createKeyPairGenerator("DiffieHellman");
            keyPairGenerator.initialize(dhSpec, crypto.getSecureRandom());
            return keyPairGenerator.generateKeyPair();
        }
    catch (GeneralSecurityException e)        {
            throw new TlsCryptoException("unable to create key pair", e);
        }
    }

}