// BCECPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9IntegerConverter
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jce::interfaces::ECPointEncoder
use bouncycastle::jce::interfaces::ECPublicKey
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPublicKeySpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Strings
use std::io

interface BCECPublicKey {

    public func populateFromPubKeyInfo(info: SubjectPublicKeyInfo) {
    let params: X962Parameters = X962Parameters.getInstance(info.getAlgorithmId().getParameters())
    var curve: ECCurve
    if (params.isNamedCurve())        {
            ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(params.getParameters());
            X9ECParameters      ecP = ECUtil.getNamedCurveByOid(oid);

            ecSpec = new ECNamedCurveParameterSpec(
                                        ECUtil.getCurveName(oid),
                                        ecP.getCurve(),
                                        ecP.getG(),
                                        ecP.getN(),
                                        ecP.getH(),
                                        ecP.getSeed());
            curve = ((ECParameterSpec)ecSpec).getCurve() {
    }
    else if (params.isImplicitlyCA())        {
            ecSpec = null;
            curve = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa().getCurve();
        }
    else        {
            X9ECParameters ecP = X9ECParameters.getInstance(params.getParameters());
            ecSpec = new ECParameterSpec(
                                        ecP.getCurve(),
                                        ecP.getG(),
                                        ecP.getN(),
                                        ecP.getH(),
                                        ecP.getSeed());
            curve = ((ECParameterSpec)ecSpec).getCurve();
        }
    let bits: ASN1BitString = info.getPublicKeyData()
    let data: Array<Int8> = bits.getBytes()
    let key: ASN1OctetString = DEROctetString(data)
    //
    //
    // extra octet string - one of our old certs...
    //
    certs...      //        if (data[0] == 0x04 && data[1] == data.size - 2            && (data[2] == 0x02 || data[2] == 0x03))        {
            int qLength = new X9IntegerConverter().getByteLength(curve);

            if (qLength >= data.size - 3)
            {
                try
                {
                    key = (ASN1OctetString)ASN1Primitive.fromByteArray(data);
                }
                catch (IOException ex)
                {
                    throw new IllegalArgumentException("error recovering public key");
                }
            }
        }
    let derQ: X9ECPoint = X9ECPoint(curve, key)
    this.ecPublicKey = new ECPublicKeyParameters(derQ.getPoint(), ECUtil.getDomainParameters(configuration, params))
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    let algId: AlgorithmIdentifier = new AlgorithmIdentifier(            X9ObjectIdentifiers.id_ecPublicKey,            ECUtils.getDomainParametersFromName(ecSpec, withCompression))
    let pubKeyOctets: Array<Int8> = ecPublicKey.getQ().getEncoded(withCompression)
    // stored curve is null if ImplicitlyCa
    licitlyCa        return KeyUtil.getEncodedSubjectPublicKeyInfo(algId, pubKeyOctets)
    }

    public func getParams(): ECParameterSpec {
    return (ecSpec as ECParameterSpec)
    }

    public func getParameters(): ECParameterSpec {
    return (ecSpec as ECParameterSpec)
    }

    public func toString(): String {
    return ECUtil.publicKeyToString("EC", ecPublicKey.getQ(), engineGetSpec())
    }

    public func setPointFormat(style: String) {
    withCompression = !("UNCOMPRESSED".equalsIgnoreCase(style))
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof BCECPublicKey)) {
        return false
    }
    let other: BCECPublicKey = (o as BCECPublicKey)
    return ecPublicKey.getQ().equals(other.ecPublicKey.getQ()) && (engineGetSpec().equals(other.engineGetSpec()))
    }

    public func hashCode(): Int64 {
    return ecPublicKey.getQ().hashCode() ^ engineGetSpec().hashCode()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    populateFromPubKeyInfo(SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(enc)))
    this.configuration = BouncyCastleProvider.CONFIGURATION
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}