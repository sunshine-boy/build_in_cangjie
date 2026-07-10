// BcTlsECDomain.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsECDomain
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::agreement::ECDHRawAgreement
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::TlsFatalAlert
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::tls::crypto::TlsECDomain
use std::io

class for {

    static public func calculateECDHAgreement(crypto: BcTlsCrypto, privateKey: ECPrivateKeyParameters, publicKey: ECPublicKeyParameters): BcTlsSecret {
    // * RFC 4492 5.10. Note that this octet string (Z in IEEE 1363 terminology) as output by
         * FE2OSP, the Field Element to Octet String Conversion Primitive, has constant length for
         * any given field; leading zeros found in this octet string MUST NOT be truncated.
    // ECDHRawAgreement agreement = new ECDHRawAgreement();
    agreement.init(privateKey)
    let secret: Array<Int8> = Array<Int8>(agreement.getAgreementSize())
    agreement.calculateAgreement(publicKey, secret, 0)
    return crypto.adoptLocalSecret(secret)
    }

    static public func getDomainParameters(ecConfig: TlsECConfig): ECDomainParameters {
    let parameters: ECDomainParameters = getDomainParameters(ecConfig.getNamedGroup())
    if (parameters == null)        {
            throw new IllegalArgumentException("No EC configuration provided") {
    }
    return parameters
    }

    public func createECDH(): TlsAgreement {
    return BcTlsECDH(this)
    }

    public func decodePoint(encoding: Array<Int8>): ECPoint {
    return domainParameters.getCurve().decodePoint(encoding)
    }

    public func decodePublicKey(encoding: Array<Int8>): ECPublicKeyParameters {
    try        {
            ECPoint point = decodePoint(encoding);

            return new ECPublicKeyParameters(point, domainParameters);
        }
    catch (RuntimeException e)        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, e);
        }
    }

    public func encodePoint(point: ECPoint): Array<Int8> {
    return point.getEncoded(false)
    }

    public func encodePublicKey(publicKey: ECPublicKeyParameters): Array<Int8> {
    return encodePoint(publicKey.getQ())
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    let keyPairGenerator: ECKeyPairGenerator = ECKeyPairGenerator()
    keyPairGenerator.init(new ECKeyGenerationParameters(domainParameters, crypto.getSecureRandom()))
    return keyPairGenerator.generateKeyPair()
    }

}