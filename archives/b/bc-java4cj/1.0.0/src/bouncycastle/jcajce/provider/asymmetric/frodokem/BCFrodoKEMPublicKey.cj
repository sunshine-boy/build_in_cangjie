// BCFrodoKEMPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.frodokem.BCFrodoKEMPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::frodokem

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::FrodoKEMPublicKeyParameters
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::jcajce::interfaces::FrodoKEMPublicKey
use bouncycastle::jcajce::spec::FrodoKEMParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io

interface BCFrodoKEMPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (FrodoKEMPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    this.algorithm = FrodoKEMParameterSpec.fromName(params.getParameters().getName()).getName()
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCFrodoKEMPublicKey)        {
            BCFrodoKEMPublicKey otherKey = (BCFrodoKEMPublicKey)o;

            return Arrays.areEqual(this.getEncoded(), otherKey.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(getEncoded())
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getPublicData(): Array<Int8> {
    return params.getPublicKey()
    }

    public func getEncoded(): Array<Int8> {
    try        {
            SubjectPublicKeyInfo pki = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(params);

            return pki.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getParameterSpec(): FrodoKEMParameterSpec {
    return FrodoKEMParameterSpec.fromName(params.getParameters().getName())
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    let keyBytes: Array<Int8> = params.getPublicKey()
    // -DM Hex.toHexString
    HexString        buf.append(getAlgorithm())            .append(" ")            .append("Public Key").append(" [")            .append(new Fingerprint(keyBytes).toString())            .append("]")            .append(nl)            .append("    public data: ")            .append(Hex.toHexString(keyBytes))            .append(nl)
    return buf.toString()
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    let enc: Array<Int8> = (in.readObject() as Array<Int8>)
    init(SubjectPublicKeyInfo.getInstance(enc))
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeObject(this.getEncoded())
    }

}