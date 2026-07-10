// BCECPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey
// 模块: bouncycastle::jcajce::provider::asymmetric::ec

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::sec::ECPrivateKeyStructure
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::provider::asymmetric::util::PKCS12BagAttributeCarrierImpl
use bouncycastle::jcajce::provider::config::ProviderConfiguration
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

interface BCECPrivateKey {

    public func populateFromPrivKeyInfo(info: PrivateKeyInfo) {
    let params: X962Parameters = X962Parameters.getInstance(info.getPrivateKeyAlgorithm().getParameters())
    if (params.isNamedCurve())        {
            ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)params.getParameters();
            X9ECParameters      ecP = ECUtil.getNamedCurveByOid(oid);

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
            X9ECParameters          ecP = X9ECParameters.getInstance(params.getParameters());
            ecSpec = new ECParameterSpec(ecP.getCurve(),
                                            ecP.getG(),
                                            ecP.getN(),
                                            ecP.getH(),
                                            ecP.getSeed());
        }
    if (info.parsePrivateKey() instanceof ASN1Integer)        {
            ASN1Integer          derD = ASN1Integer.getInstance(info.parsePrivateKey());

            this.d = derD.getValue() {
    }
    else        {
            ECPrivateKeyStructure   ec = new ECPrivateKeyStructure(ASN1Sequence.getInstance(info.parsePrivateKey()));

            this.d = ec.getKey();
            this.publicKey = ec.getPublicKey();
        }
    this.baseKey = convertToBaseKey(this)
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getFormat(): String {
    return "PKCS#8"
    }

    public func getEncoded(): Array<Int8> {
    let params: X962Parameters = ECUtils.getDomainParametersFromName(ecSpec, withCompression)
    var orderBitLength: Int64
    if (ecSpec == null)        {
            orderBitLength = ECUtil.getOrderBitLength(configuration, null, this.getD()) {
    }
    else        {
            orderBitLength = ECUtil.getOrderBitLength(configuration, ecSpec.getN(), this.getD());
        }
    var info: PrivateKeyInfo
    org.bouncycastle.asn1.sec.ECPrivateKey            keyStructure
    if (publicKey != null)        {
            keyStructure = new org.bouncycastle.asn1.sec.ECPrivateKey(orderBitLength, this.getD(), publicKey, params) {
    }
    else        {
            keyStructure = new org.bouncycastle.asn1.sec.ECPrivateKey(orderBitLength, this.getD(), params);
        }
    try        {
            info = new PrivateKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, params), keyStructure);

            return info.getEncoded(ASN1Encoding.DER);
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
    return ECUtil.privateKeyToString("EC", d, engineGetSpec())
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof BCECPrivateKey)) {
        return false
    }
    let other: BCECPrivateKey = (o as BCECPrivateKey)
    return getD().equals(other.getD()) && (engineGetSpec().equals(other.engineGetSpec()))
    }

    public func hashCode(): Int64 {
    return ECUtil.privateKeyHashCode(getD(), engineGetSpec())
    }

    public func getPublicKeyDetails(pub: BCECPublicKey): ASN1BitString {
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
    this.configuration = BouncyCastleProvider.CONFIGURATION
    this.attrCarrier = new PKCS12BagAttributeCarrierImpl()
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

    static public func convertToBaseKey(key: BCECPrivateKey): ECPrivateKeyParameters {
    org.bouncycastle.jce.interfaces.ECPrivateKey k = (org.bouncycastle.jce.interfaces.ECPrivateKey)key
    org.bouncycastle.jce.spec.ECParameterSpec s = k.getParameters()
    if (s == null)        {
            s = BouncyCastleProvider.CONFIGURATION.getEcImplicitlyCa() {
    }
    if (k.getParameters() instanceof ECNamedCurveParameterSpec)        {
            String name = ((ECNamedCurveParameterSpec)k.getParameters()).getName();
            if (name != null)
            {
                return new ECPrivateKeyParameters(
                    k.getD(),
                    new ECNamedDomainParameters(ECNamedCurveTable.getOID(name),
                        s.getCurve(), s.getG(), s.getN(), s.getH(), s.getSeed())) {
        ;
            }
    }
    return new ECPrivateKeyParameters(            k.getD(),            new ECDomainParameters(s.getCurve(), s.getG(), s.getN(), s.getH(), s.getSeed()))
    }

}