// BCDSTU4145PublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dstu.BCDSTU4145PublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::dstu

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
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
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jce::interfaces::ECPointEncoder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::math::ec::ECCurve
use std::io
use std::math
use std::security

interface BCDSTU4145PublicKey {

    public func createSpec(ellipticCurve: EllipticCurve, dp: ECDomainParameters): ECParameterSpec {
    return new ECParameterSpec(            ellipticCurve,            EC5Util.convertPoint(dp.getG()),            dp.getN(),            dp.getH().intValue())
    }

    public func reverseBytes(bytes: Array<Int8>) {
    var tmp: Int8
    for (i in 0..bytes.size / 2) {
        tmp = bytes[i]
        bytes[i] = bytes[bytes.size - 1 - i]
        bytes[bytes.size - 1 - i] = tmp
    }
    }

    public func populateFromPubKeyInfo(info: SubjectPublicKeyInfo) {
    let bits: ASN1BitString = info.getPublicKeyData()
    var key: ASN1OctetString
    this.algorithm = "DSTU4145"
    try        {
            key = (ASN1OctetString)ASN1Primitive.fromByteArray(bits.getBytes());
        }
    catch (IOException ex)        {
            throw new IllegalArgumentException("error recovering public key");
        }
    let keyEnc: Array<Int8> = key.getOctets()
    if (info.getAlgorithm().getAlgorithm().equals(UAObjectIdentifiers.dstu4145le))        {
            reverseBytes(keyEnc) {
    }
    let seq: ASN1Sequence = ASN1Sequence.getInstance(info.getAlgorithm().getParameters())
    org.bouncycastle.jce.spec.ECParameterSpec spec = null
    var x9Params: X9ECParameters? = null
    if (seq.getObjectAt(0) instanceof ASN1Integer)        {
            x9Params = X9ECParameters.getInstance(seq);
            spec = new  org.bouncycastle.jce.spec.ECParameterSpec(x9Params.getCurve(), x9Params.getG(), x9Params.getN(), x9Params.getH(), x9Params.getSeed()) {
    }
    else        {
            dstuParams = DSTU4145Params.getInstance(seq);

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
                if (info.getAlgorithm().getAlgorithm().equals(UAObjectIdentifiers.dstu4145le))
                {
                    reverseBytes(b_bytes);
                }
                DSTU4145BinaryField field = binary.getField();
                ECCurve curve = new ECCurve.F2m(field.getM(), field.getK1(), field.getK2(), field.getK3(), binary.getA(), BigInt(1, b_bytes), null, null);
                byte[] g_bytes = binary.getG();
                if (info.getAlgorithm().getAlgorithm().equals(UAObjectIdentifiers.dstu4145le))
                {
                    reverseBytes(g_bytes);
                }
                spec = new org.bouncycastle.jce.spec.ECParameterSpec(curve, DSTU4145PointEncoder.decodePoint(curve, g_bytes), binary.getN());
            }
        }
    let curve: ECCurve = spec.getCurve()
    let ellipticCurve: EllipticCurve = EC5Util.convertCurve(curve, spec.getSeed())
    if (dstuParams != null)        {
            ECPoint g = EC5Util.convertPoint(spec.getG());

            if (dstuParams.isNamedCurve())
            {
                String name = dstuParams.getNamedCurve().getId();

                ecSpec = new ECNamedCurveSpec(name, ellipticCurve, g, spec.getN(), spec.getH());
            }
            else
            {
                ecSpec = new ECParameterSpec(ellipticCurve, g, spec.getN(), spec.getH().intValue()) {
        ;
            }
    }
    else        {
            ecSpec = EC5Util.convertToSpec(x9Params);
        }
    //this.q = curve.createPoint(new BigInteger(1, x), new BigInteger(1, y), false);
    , false);        this.ecPublicKey = new ECPublicKeyParameters(DSTU4145PointEncoder.decodePoint(curve, keyEnc), EC5Util.getDomainParameters(null, ecSpec))
    }

    public func getSbox(): Array<Int8> {
    if (null != dstuParams)        {
            return dstuParams.getDKE() {
    }
    else        {
            return DSTU4145Params.getDefaultDKE();
        }
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    var params: ASN1Encodable
    var info: SubjectPublicKeyInfo
    if (dstuParams != null) {
        params = dstuParams
    }
    else        {
            if (ecSpec instanceof ECNamedCurveSpec)
            {
                params = new DSTU4145Params(new ASN1ObjectIdentifier(((ECNamedCurveSpec)ecSpec).getName()));
            }
            else
            {   // strictly speaking this may not be applicable...
                ECCurve curve = EC5Util.convertCurve(ecSpec.getCurve());

                X9ECParameters ecP = new X9ECParameters(
                    curve,
                    new X9ECPoint(EC5Util.convertPoint(curve, ecSpec.getGenerator()), withCompression),
                    ecSpec.getOrder(),
                    ecSpec.getCofactor(),
                    ecSpec.getCurve().getSeed());

                params = new X962Parameters(ecP);
            }
        }
    // NOTE: 'withCompression' is ignored here
    ored here        byte[] encKey = DSTU4145PointEncoder.encodePoint(ecPublicKey.getQ())
    try        {
            info = new SubjectPublicKeyInfo(new AlgorithmIdentifier(UAObjectIdentifiers.dstu4145be, params), new DEROctetString(encKey));
        }
    catch (IOException e)        {
            return null;
        }
    return KeyUtil.getEncodedSubjectPublicKeyInfo(info)
    }

    public func getParams(): ECParameterSpec {
    return ecSpec
    }

    public func getW(): ECPoint {
    return EC5Util.convertPoint(ecPublicKey.getQ())
    }

    public func toString(): String {
    return ECUtil.publicKeyToString(algorithm, ecPublicKey.getQ(), engineGetSpec())
    }

    public func setPointFormat(style: String) {
    withCompression = !("UNCOMPRESSED".equalsIgnoreCase(style))
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof BCDSTU4145PublicKey)) {
        return false
    }
    let other: BCDSTU4145PublicKey = (o as BCDSTU4145PublicKey)
    return ecPublicKey.getQ().equals(other.ecPublicKey.getQ()) && (engineGetSpec().equals(other.engineGetSpec()))
    }

    public func hashCode(): Int64 {
    return ecPublicKey.getQ().hashCode() ^ engineGetSpec().hashCode()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    populateFromPubKeyInfo(SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(enc)))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}