// BCMLKEMPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mlkem.BCMLKEMPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::mlkem

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::jcajce::interfaces::BCKey
use bouncycastle::jcajce::interfaces::MLKEMPublicKey
use bouncycastle::jcajce::spec::MLKEMParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io

interface BCMLKEMPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (MLKEMPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    this.algorithm = Strings.toUpperCase(MLKEMParameterSpec.fromName(params.getParameters().getName()).getName())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCMLKEMPublicKey)        {
            BCMLKEMPublicKey otherKey = (BCMLKEMPublicKey)o;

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
    return params.getEncoded()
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

    public func getParameterSpec(): MLKEMParameterSpec {
    return MLKEMParameterSpec.fromName(params.getParameters().getName())
    }

    public func toString(): String {
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    let keyBytes: Array<Int8> = params.getEncoded()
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