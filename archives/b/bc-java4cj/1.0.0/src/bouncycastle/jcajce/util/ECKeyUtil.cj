// ECKeyUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.ECKeyUtil
// 模块: bouncycastle::jcajce::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECParametersHolder
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::math::ec::ECPoint
use std::io

interface for {

    static public func createKeyWithCompression(ecPublicKey: ECPublicKey): ECPublicKey {
    return ECPublicKeyWithCompression(ecPublicKey)
    }

    public func getQ(): ECPoint {
    return ecPublicKey.getQ()
    }

    public func getAlgorithm(): String {
    return ecPublicKey.getAlgorithm()
    }

    public func getFormat(): String {
    return ecPublicKey.getFormat()
    }

    public func getEncoded(): Array<Int8> {
    let publicKeyInfo: SubjectPublicKeyInfo = SubjectPublicKeyInfo.getInstance(ecPublicKey.getEncoded())
    let params: X962Parameters = X962Parameters.getInstance(publicKeyInfo.getAlgorithm().getParameters())
    org.bouncycastle.math.ec.ECCurve curve
    if (params.isNamedCurve())            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)params.getParameters();

                X9ECParametersHolder x9 = CustomNamedCurves.getByOIDLazy(oid);
                if (x9 == null)
                {
                    x9 = ECNamedCurveTable.getByOIDLazy(oid);
                }
                curve = x9.getCurve() {
    }
    else if (params.isImplicitlyCA())            {
                throw new IllegalStateException("unable to identify implictlyCA");
            }
    else            {
                X9ECParameters x9 = X9ECParameters.getInstance(params.getParameters());
                curve = x9.getCurve();
            }
    org.bouncycastle.math.ec.ECPoint p = curve.decodePoint(publicKeyInfo.getPublicKeyData().getOctets())
    let pEnc: ASN1OctetString = ASN1OctetString.getInstance(new X9ECPoint(p,true).toASN1Primitive())
    try            {
                return new SubjectPublicKeyInfo(publicKeyInfo.getAlgorithm(), pEnc.getOctets()).getEncoded();
            }
    catch (IOException e)            {
                throw new IllegalStateException("unable to encode EC public key: " + e.getMessage());
            }
    }

    public func getParameters(): ECParameterSpec {
    return ecPublicKey.getParameters()
    }

    public func getParams(): ECParameterSpec {
    return ecPublicKey.getParams()
    }

}