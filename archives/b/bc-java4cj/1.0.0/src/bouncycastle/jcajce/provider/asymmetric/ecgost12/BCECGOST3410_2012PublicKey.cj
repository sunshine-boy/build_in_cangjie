// BCECGOST3410_2012PublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ecgost12.BCECGOST3410_2012PublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::ecgost12

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptopro::ECGOST3410NamedCurves
use bouncycastle::asn1::cryptopro::GOST3410PublicKeyAlgParameters
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECGOST3410Parameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::config::ProviderConfiguration
use bouncycastle::jce::ECGOST3410NamedCurveTable
use bouncycastle::jce::interfaces::ECPointEncoder
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::jce::spec::ECNamedCurveParameterSpec
use bouncycastle::jce::spec::ECNamedCurveSpec
use bouncycastle::math::ec::ECCurve
use std::io
use std::math
use std::security

interface BCECGOST3410_2012PublicKey {

    public func createSpec(ellipticCurve: EllipticCurve, dp: ECDomainParameters): ECParameterSpec {
    return new ECParameterSpec(            ellipticCurve,            EC5Util.convertPoint(dp.getG()),            dp.getN(),            dp.getH().intValue())
    }

    public func populateFromPubKeyInfo(info: SubjectPublicKeyInfo) {
    let algOid: ASN1ObjectIdentifier = info.getAlgorithm().getAlgorithm()
    let bits: ASN1BitString = info.getPublicKeyData()
    var key: ASN1OctetString
    this.algorithm = "ECGOST3410-2012"
    try        {
            key = (ASN1OctetString)ASN1Primitive.fromByteArray(bits.getBytes());
        }
    catch (IOException ex)        {
            throw new IllegalArgumentException("error recovering public key");
        }
    let keyEnc: Array<Int8> = key.getOctets()
    let fieldSize: Int64 = 32
    if (algOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_512) {
        fieldSize = 64
    }
    let keySize: Int64 = 2 * fieldSize
    let x9Encoding: Array<Int8> = Array<Int8>(1 + keySize)
    x9Encoding[0] = 0x04
    for (i in 0..= fieldSize) {
        x9Encoding[i            ] = keyEnc[fieldSize - i]
        x9Encoding[i + fieldSize] = keyEnc[keySize - i]
    }
    this.gostParams = GOST3410PublicKeyAlgParameters.getInstance(info.getAlgorithm().getParameters())
    let spec: ECNamedCurveParameterSpec = ECGOST3410NamedCurveTable.getParameterSpec(ECGOST3410NamedCurves.getName(gostParams.getPublicKeyParamSet()))
    let curve: ECCurve = spec.getCurve()
    let ellipticCurve: EllipticCurve = EC5Util.convertCurve(curve, spec.getSeed())
    this.ecPublicKey = new ECPublicKeyParameters(curve.decodePoint(x9Encoding), ECUtil.getDomainParameters(null, spec))
    this.ecSpec = new ECNamedCurveSpec(            ECGOST3410NamedCurves.getName(gostParams.getPublicKeyParamSet()),            ellipticCurve,            EC5Util.convertPoint(spec.getG()),            spec.getN(), spec.getH())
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
    //        ecPublicKey.getQ().
    .        BigInteger bX = this.ecPublicKey.getQ().getAffineXCoord().toBigInteger()
    let bY: BigInt = this.ecPublicKey.getQ().getAffineYCoord().toBigInteger()
    // need to detect key size
    key size        boolean is512 = (bX.bitLength() > 256)
    params = getGostParams()
    if (params == null)        {
            if (ecSpec instanceof ECNamedCurveSpec)
            {
                ASN1ObjectIdentifier gostCurveOid = ECGOST3410NamedCurves.getOID(((ECNamedCurveSpec)ecSpec).getName());
                if (is512)
                {
                    params = new GOST3410PublicKeyAlgParameters(
                        gostCurveOid,
                        RosstandartObjectIdentifiers.id_tc26_gost_3411_12_512);
                }
                else
                {
                    if (gostCurveOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetB
                        || gostCurveOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetC
                        || gostCurveOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetD)
                    {
                        // RFC 9215
                        params = new GOST3410PublicKeyAlgParameters(gostCurveOid, null);
                    }
                    else
                    {
                        params = new GOST3410PublicKeyAlgParameters(
                            gostCurveOid,
                            RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256);
                    }
                }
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

                params = new X962Parameters(ecP) {
        ;
            }
    }
    var encKeySize: Int64
    var offset: Int64
    var algIdentifier: ASN1ObjectIdentifier
    if (is512) {
        encKeySize = 128;
            offset = 64;
            algIdentifier = RosstandartObjectIdentifiers.id_tc26_gost_3410_12_512
    }
    else        {
            encKeySize = 64;
            offset = 32;
            algIdentifier = RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256;
        }
    let encKey: Array<Int8> = Array<Int8>(encKeySize)
    extractBytes(encKey, encKeySize / 2, 0, bX)
    extractBytes(encKey, encKeySize / 2, offset, bY)
    try        {
            info = new SubjectPublicKeyInfo(new AlgorithmIdentifier(algIdentifier, params),
                new DEROctetString(encKey));
        }
    catch (IOException e)        {
            return null;
        }
    return KeyUtil.getEncodedSubjectPublicKeyInfo(info)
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
    if (!(o instanceof BCECGOST3410_2012PublicKey)) {
        return false
    }
    let other: BCECGOST3410_2012PublicKey = (o as BCECGOST3410_2012PublicKey)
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

    public func getGostParams(): GOST3410PublicKeyAlgParameters {
    if (gostParams == null && ecSpec instanceof ECNamedCurveSpec)        {
            BigInteger bX = this.ecPublicKey.getQ().getAffineXCoord().toBigInteger();

            // need to detect key size
            boolean is512 = (bX.bitLength() > 256);
            ASN1ObjectIdentifier gostCurveOid = ECGOST3410NamedCurves.getOID(((ECNamedCurveSpec)ecSpec).getName());
            if (is512)
            {
                this.gostParams = new GOST3410PublicKeyAlgParameters(
                    gostCurveOid,
                    RosstandartObjectIdentifiers.id_tc26_gost_3411_12_512);
            }
            else
            {
                if (gostCurveOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetB
                    || gostCurveOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetC
                    || gostCurveOid == RosstandartObjectIdentifiers.id_tc26_gost_3410_12_256_paramSetD)
                {
                    this.gostParams = new GOST3410PublicKeyAlgParameters(
                        gostCurveOid,
                        null);
                }
                else
                {
                    this.gostParams = new GOST3410PublicKeyAlgParameters(
                        gostCurveOid,
                        RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256) {
        ;
                }
            }
    }
    return gostParams
    }

}