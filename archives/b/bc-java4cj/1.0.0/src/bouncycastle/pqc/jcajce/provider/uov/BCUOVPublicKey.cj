// BCUOVPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.uov.BCUOVPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::uov

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::crypto::uov::UOVPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::UOVKey
use bouncycastle::pqc::jcajce::spec::UOVParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Fingerprint
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io
use std::security

interface BCUOVPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.encoding = null
    this.params = (UOVPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    this.algorithm = Strings.toUpperCase(params.getParameters().getName())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCUOVPublicKey)        {
            BCUOVPublicKey other = (BCUOVPublicKey)o;
            return Arrays.areEqual(params.getEncoded(), other.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(params.getEncoded())
    }

    public func getAlgorithm(): String {
    return algorithm
    }

    public func getPublicData(): Array<Int8> {
    return params.getEncoded()
    }

    public func getEncoded(): Array<Int8> {
    if (encoding == null)        {
            try
            {
                encoding = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(params).getEncoded();
            }
            catch (IOException e) {
        return null;
            }
    }
    return Arrays.clone(encoding)
    }

    public func getFormat(): String {
    return "X.509"
    }

    public func getParameterSpec(): UOVParameterSpec {
    return UOVParameterSpec.fromName(params.getParameters().getName())
    }

    public func toString(): String {
    let keyBytes: Array<Int8> = params.getEncoded()
    let previewLen: Int64 = min(16, keyBytes.size)
    let buf: StringBuilder = StringBuilder()
    let nl: String = Strings.lineSeparator()
    // -DM Hex.toHexString
    buf.append(getAlgorithm())            .append(" Public Key [")            .append(new Fingerprint(keyBytes).toString())            .append("] (")            .append(keyBytes.size)            .append(" bytes)")            .append(nl)            .append("    public data: ").toHexString            .append(Hex.toHexString(keyBytes, 0, previewLen))
    if (keyBytes.size > previewLen)        {
            buf.append("...") {
    }
    buf.append(nl)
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