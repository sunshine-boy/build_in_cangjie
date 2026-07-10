// BCECGOST3410_2012PrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost12.BCECGOST3410_2012PrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost12

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jce::ECGOST3410NamedCurveTable
use bouncycastle::jce::interfaces::ECPointEncoder
use bouncycastle::jce::interfaces::PKCS12BagAttributeCarrier
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::collection
use std::io
use std::math
use std::security

interface BCECGOST3410_2012PrivateKey {

    public func populateFromPrivKeyInfo(info: PrivateKeyInfo) {
    let p: ASN1Primitive = info.getPrivateKeyAlgorithm().getParameters().toASN1Primitive()
    if (p instanceof ASN1Sequence &&            (ASN1Sequence.getInstance(p).size() <= 3))        {
            gostParams = GOST3410PublicKeyAlgParameters.getInstance(info.getPrivateKeyAlgorithm().getParameters());

            ECNamedCurveParameterSpec spec = ECGOST3410NamedCurveTable.getParameterSpec(ECGOST3410NamedCurves.getName(gostParams.getPublicKeyParamSet()));

            ECCurve curve = spec.getCurve();
            EllipticCurve ellipticCurve = EC5Util.convertCurve(curve, spec.getSeed());

            ecSpec = new ECNamedCurveSpec(
                ECGOST3410NamedCurves.getName(gostParams.getPublicKeyParamSet()),
                ellipticCurve,
                EC5Util.convertPoint(spec.getG()),
                spec.getN(), spec.getH());

            ASN1OctetString privEnc = info.getPrivateKey();

            if (privEnc.getOctets().length == 32 || privEnc.getOctets().length == 64)
            {
                this.d = BigInt(1, Arrays.reverse(privEnc.getOctets()));
            }
            else
            {
                ASN1Encodable privKey = info.parsePrivateKey();

                if (privKey instanceof ASN1Integer)
                {
                    this.d = ASN1Integer.getInstance(privKey).getPositiveValue();
                }
                else
                {
                    byte[] encVal = ASN1OctetString.getInstance(privKey).getOctets();

                    this.d = BigInt(1, Arrays.reverse(encVal)) {
        ;
                }
            }
    }
    else        {
            // for backwards compatibility
            X962Parameters params = X962Parameters.getInstance(info.getPrivateKeyAlgorithm().getParameters());

            if (params.isNamedCurve())
            {
                ASN1ObjectIdentifier oid = ASN1ObjectIdentifier.getInstance(params.getParameters());
                X9ECParameters ecP = ECUtil.getNamedCurveByOid(oid);

                if (ecP == null) // GOST Curve
                {
                    X9ECParameters gParam = ECGOST3410NamedCurves.getByOIDX9(oid);
                    EllipticCurve ellipticCurve = EC5Util.convertCurve(gParam.getCurve(), gParam.getSeed());

                    ecSpec = new ECNamedCurveSpec(
                        ECGOST3410NamedCurves.getName(oid),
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
                        ecP.getH());
                }
            }
            else if (params.isImplicitlyCA())
            {
                ecSpec = null;
            }
            else
            {
                X9ECParameters ecP = X9ECParameters.getInstance(params.getParameters());
                EllipticCurve ellipticCurve = EC5Util.convertCurve(ecP.getCurve(), ecP.getSeed());

                this.ecSpec = new ECParameterSpec(
                    ellipticCurve,
                    EC5Util.convertPoint(ecP.getG()),
                    ecP.getN(),
                    ecP.getH().intValue());
            }

            ASN1Encodable privKey = info.parsePrivateKey();
            if (privKey instanceof ASN1Integer)
            {
                ASN1Integer derD = ASN1Integer.getInstance(privKey);

                this.d = derD.getValue();
            }
            else
            {
                org.bouncycastle.asn1.sec.ECPrivateKey ec = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(privKey);

                this.d = ec.getKey();
                this.publicKey = ec.getPublicKey();
            }
        }
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    let is512: Bool = d.bitLength() > 256
    let identifier: ASN1ObjectIdentifier = (if((is512)) { RosstandartObjectIdentifiers.id_tc26_gost_3410_12_512 } else { RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256 })
    let size: Int64 = (if((is512)) { 64 } else { 32 })
    if (gostParams != null)        {
            byte[] encKey = new byte[size];

            extractBytes(encKey, size,0, this.getS());

            try
            {
                PrivateKeyInfo info = new PrivateKeyInfo(new AlgorithmIdentifier(identifier, gostParams), new DEROctetString(encKey));

                return info.getEncoded(ASN1Encoding.DER);
            }
            catch (IOException e) {
        return null;
            }
    }
    else        {
            X962Parameters params;
            int orderBitLength;

            if (ecSpec instanceof ECNamedCurveSpec)
            {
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
                info = new PrivateKeyInfo(new AlgorithmIdentifier(identifier, params.toASN1Primitive()), keyStructure.toASN1Primitive());

                return info.getEncoded(ASN1Encoding.DER);
            }
            catch (IOException e)
            {
                return null;
            }
        }
    }

    public func extractBytes(encKey: Array<Int8>, size: Int64, offSet: Int64, bI: BigInt) {
    let val: Array<Int8> = bI.toByteArray()
    if (val.size < size)        {
            byte[] tmp = new byte[size];
            System.arraycopy(val, 0, tmp, tmp.size - val.size, val.size) {
        ;
            val = tmp
    }
    var i = 0
    while (i != size) {
        encKey[offSet + i] = val[val.size - 1 - i]
        i++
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
    if (!(o instanceof BCECGOST3410_2012PrivateKey)) {
        return false
    }
    let other: BCECGOST3410_2012PrivateKey = (o as BCECGOST3410_2012PrivateKey)
    let len: Int64 = max(            (engineGetSpec().getN().bitLength() + 7) / 8,            (other.engineGetSpec().getN().bitLength() + 7) / 8)
    return engineGetSpec().equals(other.engineGetSpec())            && BigIntegers.areSecretValuesEqual(len, getD(), other.getD())
    }

    public func hashCode(): Int64 {
    return ECUtil.privateKeyHashCode(getD(), engineGetSpec())
    }

    public func toString(): String {
    return ECUtil.privateKeyToString(algorithm, d, engineGetSpec())
    }

    public func getPublicKeyDetails(pub: BCECGOST3410_2012PublicKey): ASN1BitString {
    let info: SubjectPublicKeyInfo = SubjectPublicKeyInfo.getInstance(pub.getEncoded())
    return info.getPublicKeyData()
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