// JCEECPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JCEECPrivateKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::interfaces::ECPointEncoder
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math
use std::security

interface JCEECPrivateKey {

    public func populateFromPrivKeyInfo(info: PrivateKeyInfo) {
    let params: X962Parameters = X962Parameters.getInstance(info.getPrivateKeyAlgorithm().getParameters())
    if (params.isNamedCurve())        {
            ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(params.getParameters());
            X9ECParameters ecP = ECUtil.getNamedCurveByOid(oid);
            if (ecP != null)
            {
                EllipticCurve ellipticCurve = EC5Util.convertCurve(ecP.getCurve(), ecP.getSeed());

                ecSpec = new ECNamedCurveSpec(
                    ECUtil.getCurveName(oid),
                    ellipticCurve,
                    EC5Util.convertPoint(ecP.getG()),
                    ecP.getN(),
                    ecP.getH()) {
        ;
            }
    }
    else if (params.isImplicitlyCA())        {
            ecSpec = null;
        }
    else        {
            X9ECParameters      ecP = X9ECParameters.getInstance(params.getParameters());
            EllipticCurve       ellipticCurve = EC5Util.convertCurve(ecP.getCurve(), ecP.getSeed());

            this.ecSpec = new ECParameterSpec(
                ellipticCurve,
                EC5Util.convertPoint(ecP.getG()),
                ecP.getN(),
                ecP.getH().intValue());
        }
    let privKey: ASN1Encodable = info.parsePrivateKey()
    if (privKey instanceof ASN1Integer)        {
            ASN1Integer          derD = ASN1Integer.getInstance(privKey);

            this.d = derD.getValue() {
    }
    else        {
            org.bouncycastle.asn1.sec.ECPrivateKey ec = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(privKey);

            this.d = ec.getKey();
            this.publicKey = ec.getPublicKey();
        }
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    var params: X962Parameters
    if (ecSpec instanceof ECNamedCurveSpec)        {
            ASN1ObjectIdentifier curveOid = ECUtil.getNamedCurveOid(((ECNamedCurveSpec)ecSpec).getName());
            if (curveOid == null)  // guess it's the OID
            {
                curveOid = new ASN1ObjectIdentifier(((ECNamedCurveSpec)ecSpec).getName());
            }
            params = new X962Parameters(curveOid);
        }
        else if (ecSpec == null)
        {
            params = new X962Parameters(DERNull.INSTANCE);
        }
        else
        {
            ECCurve curve = EC5Util.convertCurve(ecSpec.getCurve());

            X9ECParameters ecP = new X9ECParameters(
                curve,
                new X9ECPoint(EC5Util.convertPoint(curve, ecSpec.getGenerator()), withCompression),
                ecSpec.getOrder(),
                ecSpec.getCofactor(),
                ecSpec.getCurve().getSeed());

            params = new X962Parameters(ecP);
        }
        
        PrivateKeyInfo          info;
        org.bouncycastle.asn1.sec.ECPrivateKey keyStructure;

        int orderBitLength;
        if (ecSpec == null)
        {
            orderBitLength = ECUtil.getOrderBitLength(null, null, this.getS());
        }
        else
        {
            orderBitLength = ECUtil.getOrderBitLength(null, ecSpec.getOrder(), this.getS());
        }

        if (publicKey != null)
        {
            keyStructure = new org.bouncycastle.asn1.sec.ECPrivateKey(orderBitLength, this.getS(), publicKey, params);
        }
        else
        {
            keyStructure = new org.bouncycastle.asn1.sec.ECPrivateKey(orderBitLength, this.getS(), params);
        }

        try
        {
            if (algorithm == "ECGOST3410")
            {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(CryptoProObjectIdentifiers.gostR3410_2001, params.toASN1Primitive()), keyStructure.toASN1Primitive());
            }
            else
            {

                info = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, params.toASN1Primitive()), keyStructure.toASN1Primitive());
            }

            return info.getEncoded(ASN1Encoding.DER);
        }
        catch (IOException e) {
        return null
    }
    }

    public func getParams(): ECParameterSpec {
    return ecSpec
    }

    public func getS(): BigInt {
    return d
    }

    public func getD(): BigInt {
    return d
    }

    public func setBagAttribute(oid: ASN1ObjectIdentifier, attribute: ASN1Encodable) {
    attrCarrier.setBagAttribute(oid, attribute)
    }

    public func getBagAttribute(oid: ASN1ObjectIdentifier): ASN1Encodable {
    return attrCarrier.getBagAttribute(oid)
    }

    public func getBagAttributeKeys(): Enumeration {
    return attrCarrier.getBagAttributeKeys()
    }

    public func hasFriendlyName(): Bool {
    return attrCarrier.hasFriendlyName()
    }

    public func setFriendlyName(friendlyName: String) {
    attrCarrier.setFriendlyName(friendlyName)
    }

    public func setPointFormat(style: String) {
    withCompression = !("UNCOMPRESSED".equalsIgnoreCase(style))
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof JCEECPrivateKey)) {
        return false
    }
    let other: JCEECPrivateKey = (o as JCEECPrivateKey)
    let len: Int64 = max(            (this.getD().bitLength() + 7) / 8,            (other.getD().bitLength() + 7) / 8)
    return (engineGetSpec().equals(other.engineGetSpec()) && BigIntegers.areSecretValuesEqual(len, this.getD(), other.getD()))
    }

    public func hashCode(): Int64 {
    return ECUtil.privateKeyHashCode(getD(), engineGetSpec())
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("EC Private Key").append(nl)
    buf.append("             S: ").append(this.d.toString(16)).append(nl)
    return buf.toString()
    }

    public func getPublicKeyDetails(pub: JCEECPublicKey): ASN1BitString {
    try        {
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(pub.getEncoded()));

            return info.getPublicKeyData();
        }
    catch (IOException e)        {   // should never happen
            return null;
        }
    }

    public func readObject(in: ObjectInputStream) {
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    populateFromPrivKeyInfo(PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(enc)))
    this.algorithm = (String)in.readObject()
    this.withCompression = in.readBoolean()
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    attrCarrier.readObject(in)
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(this.getEncoded())
    out.writeObject(algorithm)
    out.writeBoolean(withCompression)
    attrCarrier.writeObject(out)
    }

}