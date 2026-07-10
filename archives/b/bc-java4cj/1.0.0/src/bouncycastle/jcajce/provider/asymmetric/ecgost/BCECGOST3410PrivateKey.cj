// BCECGOST3410PrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost.BCECGOST3410PrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::sec::ECPrivateKeyStructure
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::interfaces::ECPointEncoder
use bouncycastle::jce::interfaces::ECPrivateKey
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECParameterSpec
use bouncycastle::jce::spec::ECPrivateKeySpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Strings
use std::collection
use std::io
use std::math

interface BCECGOST3410PrivateKey {

    public func populateFromPrivKeyInfo(info: PrivateKeyInfo) {
    let params: X962Parameters = X962Parameters.getInstance(info.getPrivateKeyAlgorithm().getParameters())
    if (params.isNamedCurve())        {
            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)params.getParameters();
            X9ECParameters ecP = ECGOST3410NamedCurves.getByOIDX9(oid);

            ecSpec = new ECNamedCurveParameterSpec(
                ECUtil.getCurveName(oid),
                ecP.getCurve(),
                ecP.getG(),
                ecP.getN(),
                ecP.getH(),
                ecP.getSeed()) {
    }
    else if (params.isImplicitlyCA())        {
            ecSpec = null;
        }
    else        {
            X9ECParameters ecP = X9ECParameters.getInstance(params.getParameters());
            ecSpec = new ECParameterSpec(ecP.getCurve(),
                ecP.getG(),
                ecP.getN(),
                ecP.getH(),
                ecP.getSeed());
        }
    if (info.parsePrivateKey() instanceof ASN1Integer)        {
            ASN1Integer derD = ASN1Integer.getInstance(info.parsePrivateKey());

            this.d = derD.getValue() {
    }
    else        {
            ECPrivateKeyStructure ec = new ECPrivateKeyStructure(ASN1Sequence.getInstance(info.parsePrivateKey()));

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
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let dOut: ASN1OutputStream = ASN1OutputStream.create(bOut, ASN1Encoding.DER)
    var params: X962Parameters? = null
    if (ecSpec instanceof ECNamedCurveParameterSpec)        {
            ASN1ObjectIdentifier curveOid = ECUtil.getNamedCurveOid(((ECNamedCurveParameterSpec)ecSpec).getName());

            params = new X962Parameters(curveOid) {
    }
    else if (ecSpec == null)        {
            params = new X962Parameters(DERNull.INSTANCE);
        }
    else        {
            ECParameterSpec p = (ECParameterSpec)ecSpec;

            ECPoint pG = p.getG().normalize();
            ECPoint g = pG.getCurve().createPoint(pG.getAffineXCoord().toBigInteger(), pG.getAffineYCoord().toBigInteger());

            X9ECParameters ecP = new X9ECParameters(
                p.getCurve(),
                new X9ECPoint(g, withCompression),
                p.getN(),
                p.getH(),
                p.getSeed());

            params = new X962Parameters(ecP);
        }
    var info: PrivateKeyInfo
    var keyStructure: ECPrivateKeyStructure
    if (publicKey != null)        {
            keyStructure = new ECPrivateKeyStructure(this.getD(), publicKey, params) {
    }
    else        {
            keyStructure = new ECPrivateKeyStructure(this.getD(), params);
        }
    try        {
            if (algorithm == "ECGOST3410")
            {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(CryptoProObjectIdentifiers.gostR3410_2001, params), keyStructure);
            }
            else
            {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, params), keyStructure);
            }

            return KeyUtil.getEncodedPrivateKeyInfo(info);
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getParams(): ECParameterSpec {
    return (ecSpec as ECParameterSpec)
    }

    public func getParameters(): ECParameterSpec {
    return (ecSpec as ECParameterSpec)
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

    public func toString(): String {
    return ECUtil.privateKeyToString(algorithm, d, engineGetSpec())
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof BCECGOST3410PrivateKey)) {
        return false
    }
    let other: BCECGOST3410PrivateKey = (o as BCECGOST3410PrivateKey)
    return getD().equals(other.getD()) && (engineGetSpec().equals(other.engineGetSpec()))
    }

    public func hashCode(): Int64 {
    return ECUtil.privateKeyHashCode(getD(), engineGetSpec())
    }

    public func getPublicKeyDetails(pub: BCECGOST3410PublicKey): ASN1BitString {
    try        {
            SubjectPublicKeyInfo info = SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(pub.getEncoded()));

            return info.getPublicKeyData();
        }
    catch (IOException e)        {   // should never happen
            return null;
        }
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    populateFromPrivKeyInfo(PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(enc)))
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}