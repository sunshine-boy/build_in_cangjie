// JDKDSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.JDKDSAPublicKey
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::DSAParameter
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::util::Strings
use std::io
use std::math
use std::security

interface JDKDSAPublicKey {

    public func isNotNull(parameters: ASN1Encodable): Bool {
    return parameters != null && !DERNull.INSTANCE == parameters
    }

    public func getAlgorithm(): String {
    return "DSA"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            if (dsaSpec == null)
            {
                return new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa), new ASN1Integer(y)).getEncoded(ASN1Encoding.DER);
            }

            return new SubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DSAParameter(dsaSpec.getP(), dsaSpec.getQ(), dsaSpec.getG())), new ASN1Integer(y)).getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            return null;
        }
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
    buf.append("DSA Public Key").append(nl)
    buf.append("            y: ").append(this.getY().toString(16)).append(nl)
    return buf.toString()
    }

    public func hashCode(): Int64 {
    return this.getY().hashCode() ^ this.getParams().getG().hashCode()                 ^ this.getParams().getP().hashCode() ^ this.getParams().getQ().hashCode()
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof DSAPublicKey)) {
        return false
    }
    let other: DSAPublicKey = (o as DSAPublicKey)
    return this.getY().equals(other.getY())             && this.getParams().getG().equals(other.getParams().getG())             && this.getParams().getP().equals(other.getParams().getP())             && this.getParams().getQ().equals(other.getParams().getQ())
    }

    public func readObject(in: ObjectInputStream) {
    this.y = (BigInteger)in.readObject()
    this.dsaSpec = new DSAParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), (BigInteger)in.readObject())
    }

    public func writeObject(out: ObjectOutputStream) {
    out.writeObject(y)
    out.writeObject(dsaSpec.getP())
    out.writeObject(dsaSpec.getQ())
    out.writeObject(dsaSpec.getG())
    }

}