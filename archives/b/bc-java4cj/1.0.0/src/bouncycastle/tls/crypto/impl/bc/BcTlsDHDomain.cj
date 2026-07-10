// BcTlsDHDomain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsDHDomain
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::agreement::DHBasicAgreement
use bouncycastle::crypto::generators::DHBasicKeyPairGenerator
use bouncycastle::crypto::params::DHKeyGenerationParameters
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPrivateKeyParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsDHUtils
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::DHGroup
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsDHDomain
use bouncycastle::util::BigIntegers
use std::io
use std::math

class for {

    static public func encodeValue(dh: DHParameters, padded: Bool, x: BigInt): Array<Int8> {
    return (if(padded) { BigIntegers.asUnsignedByteArray(getValueLength(dh), x) } else { BigIntegers.asUnsignedByteArray(x) })
    }

    static public func getValueLength(dh: DHParameters): Int64 {
    return (dh.getP().bitLength() + 7) / 8
    }

    static public func calculateDHAgreement(crypto: BcTlsCrypto, privateKey: DHPrivateKeyParameters, publicKey: DHPublicKeyParameters, padded: Bool): BcTlsSecret {
    let basicAgreement: DHBasicAgreement = DHBasicAgreement()
    basicAgreement.init(privateKey)
    let agreementValue: BigInt = basicAgreement.calculateAgreement(publicKey)
    let secret: Array<Int8> = encodeValue(privateKey.getParameters(), padded, agreementValue)
    return crypto.adoptLocalSecret(secret)
    }

    static public func getDomainParameters(dhConfig: TlsDHConfig): DHParameters {
    let dhGroup: DHGroup = TlsDHUtils.getDHGroup(dhConfig)
    if (dhGroup == null)        {
            throw new IllegalArgumentException("No DH configuration provided") {
    }
    return new DHParameters(dhGroup.getP(), dhGroup.getG(), dhGroup.getQ(), dhGroup.getL())
    }

    public func createDH(): TlsAgreement {
    return BcTlsDH(this)
    }

    public func decodeParameter(encoding: Array<Int8>): BigInt {
    if (isPadded && getValueLength(domainParameters) != encoding.size)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    return BigInt(1, encoding)
    }

    public func decodePublicKey(encoding: Array<Int8>): DHPublicKeyParameters {
    // * RFC 7919 3. [..] the client MUST verify that dh_Ys is in the range 1 < dh_Ys < dh_p - 1.
         * If dh_Ys is not in this range, the client MUST terminate the connection with a fatal
         * handshake_failure(40) alert.
    // try        {
            BigInteger y = decodeParameter(encoding);

            return new DHPublicKeyParameters(y, domainParameters);
        }
    catch (RuntimeException e)        {
            throw new TlsFatalAlert(AlertDescription.handshake_failure, e);
        }
    }

    public func encodeParameter(x: BigInt): Array<Int8> {
    return encodeValue(domainParameters, isPadded, x)
    }

    public func encodePublicKey(publicKey: DHPublicKeyParameters): Array<Int8> {
    return encodeValue(domainParameters, true, publicKey.getY())
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let keyPairGenerator: DHBasicKeyPairGenerator = DHBasicKeyPairGenerator()
    keyPairGenerator.init(new DHKeyGenerationParameters(crypto.getSecureRandom(), domainParameters))
    return keyPairGenerator.generateKeyPair()
    }

}