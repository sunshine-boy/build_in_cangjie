// BCElGamalPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.elgamal.BCElGamalPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::elgamal

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::ElGamalPublicKeyParameters
use bouncycastle::internal::asn1::oiw::ElGamalParameter
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::jce::interfaces::ElGamalPublicKey
use bouncycastle::jce::spec::ElGamalParameterSpec
use bouncycastle::jce::spec::ElGamalPublicKeySpec
use javax::crypto::interfaces::DHPublicKey
use javax::crypto::spec::DHParameterSpec
use javax::crypto::spec::DHPublicKeySpec
use std::io
use std::math

interface BCElGamalPublicKey {

    public func getAlgorithm(): String {
    return "ElGamal"
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            SubjectPublicKeyInfo    info = new SubjectPublicKeyInfo(new AlgorithmIdentifier(OIWObjectIdentifiers.elGamalAlgorithm, new ElGamalParameter(elSpec.getP(), elSpec.getG())), new ASN1Integer(y));

            return info.getEncoded(ASN1Encoding.DER);
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getParameters(): ElGamalParameterSpec {
    return elSpec
    }

    public func getParams(): DHParameterSpec {
    return new DHParameterSpec(elSpec.getP(), elSpec.getG())
    }

    public func getY(): BigInt {
    return y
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
    this.elSpec = new ElGamalParameterSpec((BigInteger)in.readObject(), (BigInteger)in.readObject())
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(elSpec.getP())
    out.writeObject(elSpec.getG())
    }

}