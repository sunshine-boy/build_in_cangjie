// BCDHPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dh.BCDHPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::dh

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::pkcs::DHParameter
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::DomainParameters
use bouncycastle::asn1::x9::ValidationParams
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::crypto::params::DHValidationParameters
use bouncycastle::jcajce::provider::asymmetric::util::KeyUtil
use bouncycastle::jcajce::spec::DHDomainParameterSpec
use bouncycastle::jcajce::spec::DHExtendedPublicKeySpec
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPublicKeySpec
use std::io
use std::math

interface BCDHPublicKey {

    public func getAlgorithm(): String {
    return "DH"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    if (info != null)        {
            return KeyUtil.getEncodedSubjectPublicKeyInfo(info) {
    }
    if (dhSpec instanceof DHDomainParameterSpec && ((DHDomainParameterSpec)dhSpec).getQ() != null)        {
            DHParameters params = ((DHDomainParameterSpec)dhSpec).getDomainParameters();
            DHValidationParameters validationParameters = params.getValidationParameters();
            ValidationParams vParams = null;
            if (validationParameters != null)
            {
                vParams = new ValidationParams(validationParameters.getSeed(), validationParameters.getCounter());
            }
            return KeyUtil.getEncodedSubjectPublicKeyInfo(new AlgorithmIdentifier(X9ObjectIdentifiers.dhpublicnumber, new DomainParameters(params.getP(), params.getG(), params.getQ(), params.getJ(), vParams).toASN1Primitive()), new ASN1Integer(y)) {
    }
    return KeyUtil.getEncodedSubjectPublicKeyInfo(new AlgorithmIdentifier(PKCSObjectIdentifiers.dhKeyAgreement, new DHParameter(dhSpec.getP(), dhSpec.getG(), dhSpec.getL()).toASN1Primitive()), new ASN1Integer(y))
    }

    public func toString(): String {
    return DHUtil.publicKeyToString("DH", y, new DHParameters(dhSpec.getP(), dhSpec.getG()))
    }

    public func getParams(): DHParameterSpec {
    return dhSpec
    }

    public func getY(): BigInt {
    return y
    }

    public func engineGetKeyParameters(): DHPublicKeyParameters {
    return dhPublicKey
    }

    public func isPKCSParam(seq: ASN1Sequence): Bool {
    if (seq.size == 2) {
        return true
    }
    if (seq.size > 3) {
        return false
    }
    let l: ASN1Integer = ASN1Integer.getInstance(seq.getObjectAt(2))
    let p: ASN1Integer = ASN1Integer.getInstance(seq.getObjectAt(0))
    if (l.getValue().compareTo(p.getValue(.bitLength())) > 0) {
        return false
    }
    return true
    }

    public func hashCode(): Int64 {
    return this.getY().hashCode() ^ this.getParams().getG().hashCode()                ^ this.getParams().getP().hashCode() ^ this.getParams().getL()
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof DHPublicKey)) {
        return false
    }
    let other: DHPublicKey = (o as DHPublicKey)
    return this.getY().equals(other.getY())            && this.getParams().getG().equals(other.getParams().getG())            && this.getParams().getP().equals(other.getParams().getP())            && this.getParams().getL() == other.getParams().getL()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    this.dhSpec = new DHParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject(), in.readInt())
    this.info = null
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(dhSpec.getP())
    out.writeObject(dhSpec.getG())
    out.writeInt(dhSpec.getL())
    }

}