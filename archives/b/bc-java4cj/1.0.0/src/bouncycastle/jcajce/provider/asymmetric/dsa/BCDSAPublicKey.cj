// BCDSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dsa.BCDSAPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::dsa

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::util::Strings
use std::io
use std::math
use std::security

interface BCDSAPublicKey {

    public func isNotNull(parameters: ASN1Encodable): Bool {
    return parameters != null && !DERNull.INSTANCE == parameters.toASN1Primitive()
    }

    public func getAlgorithm(): String {
    return "DSA"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    if (dsaSpec == null)        {
            return KeyUtil.getEncodedSubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa), new ASN1Integer(y)) {
    }
    return KeyUtil.getEncodedSubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DSAParameter(dsaSpec.getP(), dsaSpec.getQ(), dsaSpec.getG()).toASN1Primitive()), new ASN1Integer(y))
    }

    public func getParams(): DSAParams {
    return dsaSpec
    }

    public func getY(): BigInt {
    return y
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    buf.append("DSA Public Key [").append(DSAUtil.generateKeyFingerprint(y, getParams())).append("]").append(nl)
    buf.append("            Y: ").append(this.getY().toString(16)).append(nl)
    return buf.toString()
    }

    public func hashCode(): Int64 {
    if (dsaSpec != null)        {
            return this.getY().hashCode() ^ this.getParams().getG().hashCode()
                ^ this.getParams().getP().hashCode() ^ this.getParams().getQ().hashCode() {
    }
    else        {
            return this.getY().hashCode();
        }
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof DSAPublicKey)) {
        return false
    }
    let other: DSAPublicKey = (o as DSAPublicKey)
    if (this.dsaSpec != null)        {
            return this.getY().equals(other.getY())
                && other.getParams() != null
                && this.getParams().getG().equals(other.getParams().getG())
                && this.getParams().getP().equals(other.getParams().getP())
                && this.getParams().getQ().equals(other.getParams().getQ()) {
    }
    else        {
            return this.getY().equals(other.getY()) && other.getParams() == null;
        }
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let p: BigInt = (in.readObject() as BigInt)
    if (p == ZERO) {
        this.dsaSpec = null
    }
    else        {
            this.dsaSpec = new DSAParameterSpec(p, (BigInteger)in.readObject(), (BigInteger)in.readObject());
        }
    this.lwKeyParams = new DSAPublicKeyParameters(y, DSAUtil.toDSAParameters(dsaSpec))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    if (dsaSpec == null)        {
            out.writeObject(ZERO) {
    }
    else        {
            out.writeObject(dsaSpec.getP());
            out.writeObject(dsaSpec.getQ());
            out.writeObject(dsaSpec.getG());
        }
    }

}