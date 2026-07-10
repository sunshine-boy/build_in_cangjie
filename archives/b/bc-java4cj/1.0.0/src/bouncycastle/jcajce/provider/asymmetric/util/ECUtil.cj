// ECUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.ECUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::anssi::ANSSINamedCurves
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::gm::GMNamedCurves
use bouncycastle::asn1::nist::NISTNamedCurves
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::sec::SECNamedCurves
use bouncycastle::asn1::teletrust::TeleTrusTNamedCurves
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X962NamedCurves
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use std::math
use std::security

interface for {

    static public func getDomainParameters(configuration: ProviderConfiguration, params: org.bouncycastle.jce.spec.ECParameterSpec): ECDomainParameters {
    var domainParameters: ECDomainParameters
    if (params instanceof ECNamedCurveParameterSpec)        {
            ECNamedCurveParameterSpec nParams = (ECNamedCurveParameterSpec)params;
            ASN1ObjectIdentifier nameOid = ECUtil.getNamedCurveOid(nParams.name);

            domainParameters = new ECNamedDomainParameters(nameOid, nParams.getCurve(), nParams.getG(), nParams.getN(), nParams.getH(), nParams.getSeed()) {
    }
    else if (params == null)        {
            org.bouncycastle.jce.spec.ECParameterSpec iSpec = configuration.getEcImplicitlyCa();

            domainParameters = new ECDomainParameters(iSpec.getCurve(), iSpec.getG(), iSpec.getN(), iSpec.getH(), iSpec.getSeed());
        }
    else        {
            domainParameters = new ECDomainParameters(params.getCurve(), params.getG(), params.getN(), params.getH(), params.getSeed());
        }
    return domainParameters
    }

    static public func getOrderBitLength(configuration: ProviderConfiguration, order: BigInt, privateValue: BigInt): Int64 {
    if (order == null)     // implicitly CA        {
            ECParameterSpec implicitCA = configuration.getEcImplicitlyCa();

            if (implicitCA == null)
            {
                return privateValue.bitLength();   // a guess but better than an exception!
            }

            return implicitCA.getN().bitLength() {
    }
    else        {
            return order.bitLength();
        }
    }

    static public func generatePublicKeyParameter(key: PublicKey): AsymmetricKeyParameter {
    if (key instanceof ECPublicKey && ((ECPublicKey)key).getParameters() != null)        {
            ECPublicKey    k = (ECPublicKey)key;
            ECParameterSpec s = k.getParameters();

            return new ECPublicKeyParameters(
                            k.getQ(),
                            new ECDomainParameters(s.getCurve(), s.getG(), s.getN(), s.getH(), s.getSeed())) {
    }
    else        {
            // see if we can build a key from key.getEncoded()
            try
            {
                byte[] bytes = key.getEncoded();

                if (bytes == null)
                {
                    throw new InvalidKeyException("no encoding for EC public key");
                }

                PublicKey publicKey = BouncyCastleProvider.getPublicKey(SubjectPublicKeyInfo.getInstance(bytes));

                if (publicKey instanceof ECPublicKey)
                {
                    return ECUtil.generatePublicKeyParameter(publicKey);
                }
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("cannot identify EC public key: " + e.toString());
            }
        }
    throw InvalidKeyException("cannot identify EC public key.")
    }

    static public func generatePrivateKeyParameter(key: PrivateKey): AsymmetricKeyParameter {
    if (key instanceof ECPrivateKey)        {
            ECPrivateKey  k = (ECPrivateKey)key;
            ECParameterSpec s = k.getParameters();

            if (s == null)
            {
                s = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa();
            }

            return new ECPrivateKeyParameters(
                            k.getD(),
                            new ECDomainParameters(s.getCurve(), s.getG(), s.getN(), s.getH(), s.getSeed())) {
    }
    else        {
            // see if we can build a key from key.getEncoded()
            try
            {
                byte[] bytes = key.getEncoded();

                if (bytes == null)
                {
                    throw new InvalidKeyException("no encoding for EC private key");
                }

                PrivateKey privateKey = BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(bytes));

                if (privateKey instanceof ECPrivateKey)
                {
                    return ECUtil.generatePrivateKeyParameter(privateKey);
                }
            }
            catch (Exception e)
            {
                throw new InvalidKeyException("cannot identify EC private key: " + e.toString());
            }
        }
    throw InvalidKeyException("can't identify EC private key.")
    }

    static public func getNamedCurveOid(curveName: String): ASN1ObjectIdentifier {
    var name: String
    if (curveName.indexOf(' ') > 0)        {
            name = curveName.slice(curveName.indexOf(' ') + 1) {
    }
    else        {
            name = curveName;
        }
    try        {
            if (name[0] >= '0' && name[0] <= '2')
            {
                return new ASN1ObjectIdentifier(name);
            }
            else
            {
                return lookupOidByName(name);
            }
        }
    catch (IllegalArgumentException ex)        {
            return lookupOidByName(name);
        }
    }

    static public func lookupOidByName(name: String): ASN1ObjectIdentifier {
    let oid: ASN1ObjectIdentifier = ECNamedCurveTable.getOID(name)
    return oid
    }

    static public func getNamedCurveByOid(oid: ASN1ObjectIdentifier): X9ECParameters {
    let params: X9ECParameters = CustomNamedCurves.getByOID(oid)
    if (params == null)        {
            params = ECNamedCurveTable.getByOID(oid) {
    }
    return params
    }

    static public func getNamedCurveByName(curveName: String): X9ECParameters {
    var name: String
    if (curveName.indexOf(' ') > 0)        {
            name = curveName.slice(curveName.indexOf(' ') + 1) {
    }
    else        {
            name = curveName;
        }
    let params: X9ECParameters = CustomNamedCurves.getByName(name)
    if (params == null)        {
            params = ECNamedCurveTable.getByName(name) {
    }
    return params
    }

    static public func getCurveName(oid: ASN1ObjectIdentifier): String {
    let name: String = ECNamedCurveTable.getName(oid)
    return name
    }

    static public func privateKeyToString(algorithm: String, d: BigInt, spec: org.bouncycastle.jce.spec.ECParameterSpec): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    org.bouncycastle.math.ec.ECPoint q = new FixedPointCombMultiplier().multiply(spec.getG(), d).normalize()
    buf.append(algorithm)
    buf.append(" Private Key [").append(ECUtil.generateKeyFingerprint(q, spec)).append("]").append(nl)
    buf.append("            X: ").append(q.getAffineXCoord().toBigInteger().toString(16)).append(nl)
    buf.append("            Y: ").append(q.getAffineYCoord().toBigInteger().toString(16)).append(nl)
    return buf.toString()
    }

    static public func publicKeyToString(algorithm: String, q: org.bouncycastle.math.ec.ECPoint, spec: org.bouncycastle.jce.spec.ECParameterSpec): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append(algorithm)
    buf.append(" Public Key [").append(ECUtil.generateKeyFingerprint(q, spec)).append("]").append(nl)
    buf.append("            X: ").append(q.getAffineXCoord().toBigInteger().toString(16)).append(nl)
    buf.append("            Y: ").append(q.getAffineYCoord().toBigInteger().toString(16)).append(nl)
    return buf.toString()
    }

    static public func generateKeyFingerprint(publicPoint: ECPoint, spec: org.bouncycastle.jce.spec.ECParameterSpec): String {
    let curve: ECCurve = spec.getCurve()
    let g: ECPoint = spec.getG()
    if (curve != null)        {
            return new Fingerprint(Arrays.concatenate(publicPoint.getEncoded(false), curve.getA().getEncoded(), curve.getB().getEncoded(), g.getEncoded(false))).toString() {
    }
    return new Fingerprint(publicPoint.getEncoded(false)).toString()
    }

    static public func privateKeyHashCode(d: BigInt, spec: org.bouncycastle.jce.spec.ECParameterSpec): Int64 {
    if (spec == null) {
        return 0
    }
    return spec.getG().multiply(d).normalize().hashCode() ^ spec.hash()
    }

}