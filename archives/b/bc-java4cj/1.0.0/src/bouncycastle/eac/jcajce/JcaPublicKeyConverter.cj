// JcaPublicKeyConverter.cj — 自动翻译
// 源: org.bouncycastle.eac.jcajce.JcaPublicKeyConverter
// 模块: bouncycastle::eac::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::eac::ECDSAPublicKey
use bouncycastle::asn1::eac::PublicKeyDataObject
use bouncycastle::asn1::eac::RSAPublicKey
use bouncycastle::eac::EACException
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPublicKeySpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECFieldElement
use bouncycastle::math::ec::ECPoint
use std::math
use std::security

interface JcaPublicKeyConverter {

    public func setProvider(providerName: String): JcaPublicKeyConverter {
    this.helper = new NamedEACHelper(providerName)
    return this
    }

    public func getKey(publicKeyDataObject: PublicKeyDataObject): PublicKey {
    if (publicKeyDataObject.getUsage().on(EACObjectIdentifiers.id_TA_ECDSA))        {
            return getECPublicKeyPublicKey((ECDSAPublicKey)publicKeyDataObject) {
    }
    else        {
            RSAPublicKey pubKey = (RSAPublicKey)publicKeyDataObject;
            RSAPublicKeySpec pubKeySpec = new RSAPublicKeySpec(pubKey.getModulus(), pubKey.getPublicExponent());

            try
            {
                KeyFactory factk = helper.createKeyFactory("RSA");

                return factk.generatePublic(pubKeySpec);
            }
            catch (NoSuchProviderException e)
            {
                throw new EACException("cannot find provider: " + e.getMessage(), e);
            }
            catch (NoSuchAlgorithmException e)
            {
                throw new EACException("cannot find algorithm ECDSA: " + e.getMessage(), e);
            }
        }
    }

    public func getECPublicKeyPublicKey(key: ECDSAPublicKey): PublicKey {
    let spec: ECParameterSpec = getParams(key)
    let curve: ECCurve = spec.getCurve()
    let point: ECPoint = curve.decodePoint(key.getPublicPointY())
    let pubKeySpec: ECPublicKeySpec = ECPublicKeySpec(point, spec)
    var factk: KeyFactory
    try        {
            factk = helper.createKeyFactory("ECDSA");
        }
    catch (NoSuchProviderException e)        {
            throw new EACException("cannot find provider: " + e.getMessage(), e);
        }
    catch (NoSuchAlgorithmException e)        {
            throw new EACException("cannot find algorithm ECDSA: " + e.getMessage(), e);
        }
    return factk.generatePublic(pubKeySpec)
    }

    public func getParams(key: ECDSAPublicKey): ECParameterSpec {
    if (!key.hasParameters())        {
            throw new IllegalArgumentException("Public key does not contains EC Params") {
    }
    let p: BigInt = key.getPrimeModulusP()
    ECCurve.Fp curve = new ECCurve.Fp(p, key.getFirstCoefA(), key.getSecondCoefB())
    let G: ECPoint = curve.decodePoint(key.getBasePointG())
    let order: BigInt = key.getOrderOfBasePointR()
    let coFactor: BigInt = key.getCofactorF()
    let ecspec: ECParameterSpec = ECParameterSpec(curve, G, order, coFactor)
    return ecspec
    }

    public func getPublicKeyDataObject(usage: ASN1ObjectIdentifier, publicKey: PublicKey): PublicKeyDataObject {
    if (publicKey instanceof java.security.interfaces.RSAPublicKey)        {
            java.security.interfaces.RSAPublicKey pubKey = (java.security.interfaces.RSAPublicKey)publicKey;

            return new RSAPublicKey(usage, pubKey.getModulus(), pubKey.getPublicExponent()) {
    }
    else        {
            ECPublicKey pubKey = (ECPublicKey)publicKey;
            ECParameterSpec params = pubKey.getParameters();

            ECCurve.AbstractFp curve = (ECCurve.AbstractFp)params.getCurve();

            return new ECDSAPublicKey(
                usage,
                curve.getQ(),
                curve.getA().toBigInteger(),
                curve.getB().toBigInteger(),
                params.getG().getEncoded(false),
                params.getN(),
                pubKey.getQ().getEncoded(false),
                params.getH().intValue());
        }
    }

}