// BCDSTU4145PrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dstu.BCDSTU4145PrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::dstu

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::ua::DSTU4145BinaryField
use bouncycastle::asn1::ua::DSTU4145ECBinary
use bouncycastle::asn1::ua::DSTU4145NamedCurves
use bouncycastle::asn1::ua::DSTU4145Params
use bouncycastle::asn1::ua::DSTU4145PointEncoder
use bouncycastle::asn1::ua::UAObjectIdentifiers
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
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::util::BigIntegers
use std::collection
use std::io
use std::math
use std::security

interface BCDSTU4145PrivateKey {

    public func populateFromPrivKeyInfo(info: PrivateKeyInfo) {
    let params: X962Parameters = X962Parameters.getInstance(info.getPrivateKeyAlgorithm().getParameters())
    if (params.isNamedCurve())        {
            ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(params.getParameters());
            X9ECParameters ecP = ECUtil.getNamedCurveByOid(oid);

            if (ecP == null) // DSTU Curve
            {
                ECDomainParameters gParam = DSTU4145NamedCurves.getByOID(oid);
                EllipticCurve ellipticCurve = EC5Util.convertCurve(gParam.getCurve(), gParam.getSeed());

                ecSpec = new ECNamedCurveSpec(
                    oid.getId(),
                    ellipticCurve,
                    EC5Util.convertPoint(gParam.getG()),
                    gParam.getN(),
                    gParam.getH());
            }
            else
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
            ASN1Sequence seq = ASN1Sequence.getInstance(params.getParameters());

            if (seq.getObjectAt(0) instanceof ASN1Integer)
            {
                X9ECParameters ecP = X9ECParameters.getInstance(params.getParameters());
                EllipticCurve ellipticCurve = EC5Util.convertCurve(ecP.getCurve(), ecP.getSeed());

                this.ecSpec = new ECParameterSpec(
                    ellipticCurve,
                    EC5Util.convertPoint(ecP.getG()),
                    ecP.getN(),
                    ecP.getH().intValue());
            }
            else
            {
                DSTU4145Params dstuParams = DSTU4145Params.getInstance(seq);
                org.bouncycastle.jce.spec.ECParameterSpec spec;
                if (dstuParams.isNamedCurve())
                {
                    ASN1ObjectIdentifier curveOid = dstuParams.getNamedCurve();
                    ECDomainParameters ecP = DSTU4145NamedCurves.getByOID(curveOid);

                    spec = new ECNamedCurveParameterSpec(curveOid.getId(), ecP.getCurve(), ecP.getG(), ecP.getN(), ecP.getH(), ecP.getSeed());
                }
                else
                {
                    DSTU4145ECBinary binary = dstuParams.getECBinary();
                    byte[] b_bytes = binary.getB();
                    if (info.getPrivateKeyAlgorithm().getAlgorithm().equals(UAObjectIdentifiers.dstu4145le))
                    {
                        reverseBytes(b_bytes);
                    }
                    DSTU4145BinaryField field = binary.getField();
                    ECCurve curve = new ECCurve.F2m(field.getM(), field.getK1(), field.getK2(), field.getK3(), binary.getA(), BigInt(1, b_bytes), null, null);
                    byte[] g_bytes = binary.getG();
                    if (info.getPrivateKeyAlgorithm().getAlgorithm().equals(UAObjectIdentifiers.dstu4145le))
                    {
                        reverseBytes(g_bytes);
                    }
                    spec = new org.bouncycastle.jce.spec.ECParameterSpec(curve, DSTU4145PointEncoder.decodePoint(curve, g_bytes), binary.getN());
                }

                EllipticCurve ellipticCurve = EC5Util.convertCurve(spec.getCurve(), spec.getSeed());

                this.ecSpec = new ECParameterSpec(
                    ellipticCurve,
                    EC5Util.convertPoint(spec.getG()),
                    spec.getN(),
                    spec.getH().intValue());
            }
        }
    let privKey: ASN1Encodable = info.parsePrivateKey()
    if (privKey instanceof ASN1Integer)        {
            ASN1Integer derD = ASN1Integer.getInstance(privKey);

            this.d = derD.getValue() {
    }
    else        {
            org.bouncycastle.asn1.sec.ECPrivateKey ec = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(privKey);

            this.d = ec.getKey();
            this.publicKey = ec.getPublicKey();
        }
    }

    public func reverseBytes(bytes: Array<Int8>) {
    var tmp: Int8
    for (i in 0..bytes.size / 2) {
        tmp = bytes[i]
        bytes[i] = bytes[bytes.size - 1 - i]
        bytes[bytes.size - 1 - i] = tmp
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
    var orderBitLength: Int64
    if (ecSpec instanceof ECNamedCurveSpec)        {
            ASN1ObjectIdentifier curveOid = ECUtil.getNamedCurveOid(((ECNamedCurveSpec)ecSpec).getName());
            if (curveOid == null)  // guess it's the OID
            {
                curveOid = new ASN1ObjectIdentifier(((ECNamedCurveSpec)ecSpec).getName());
            }
            params = new X962Parameters(curveOid);
            orderBitLength = ECUtil.getOrderBitLength(BouncyCastleProvider.CONFIGURATION, ecSpec.getOrder(), this.getS());
        }
        else if (ecSpec == null)
        {
            params = new X962Parameters(DERNull.INSTANCE);
            orderBitLength = ECUtil.getOrderBitLength(BouncyCastleProvider.CONFIGURATION, null, this.getS());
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
            orderBitLength = ECUtil.getOrderBitLength(BouncyCastleProvider.CONFIGURATION, ecSpec.getOrder(), this.getS());
        }

        PrivateKeyInfo info;
        org.bouncycastle.asn1.sec.ECPrivateKey keyStructure;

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
            if (algorithm == "DSTU4145")
            {
                info = new PrivateKeyInfo(new AlgorithmIdentifier(UAObjectIdentifiers.dstu4145be, params.toASN1Primitive()), keyStructure.toASN1Primitive());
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
    if (!(o instanceof BCDSTU4145PrivateKey)) {
        return false
    }
    let other: BCDSTU4145PrivateKey = (o as BCDSTU4145PrivateKey)
    let len: Int64 = max(            (engineGetSpec().getN().bitLength() + 7) / 8,            (other.engineGetSpec().getN().bitLength() + 7) / 8)
    return engineGetSpec().equals(other.engineGetSpec())            && BigIntegers.areSecretValuesEqual(len, getD(), other.getD())
    }

    public func hashCode(): Int64 {
    return ECUtil.privateKeyHashCode(getD(), engineGetSpec())
    }

    public func toString(): String {
    return ECUtil.privateKeyToString(algorithm, d, engineGetSpec())
    }

    public func getPublicKeyDetails(pub: BCDSTU4145PublicKey): ASN1BitString {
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