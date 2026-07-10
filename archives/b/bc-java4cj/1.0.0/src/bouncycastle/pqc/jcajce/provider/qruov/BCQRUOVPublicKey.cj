// BCQRUOVPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.qruov.BCQRUOVPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::qruov

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::crypto::qruov::QRUOVPublicKeyParameters
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::QRUOVKey
use bouncycastle::pqc::jcajce::spec::QRUOVParameterSpec
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCQRUOVPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (QRUOVPublicKeyParameters)PublicKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCQRUOVPublicKey)        {
            BCQRUOVPublicKey otherKey = (BCQRUOVPublicKey)o;
            return Arrays.areEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(params.getEncoded())
    }

    public func getAlgorithm(): String {
    return Strings.toUpperCase(canonicalName())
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

    public func getParameterSpec(): QRUOVParameterSpec {
    return QRUOVParameterSpec.fromName(canonicalName())
    }

    public func canonicalName(): String {
    let raw: String = params.getParameters().getName()
    let dash: Int64 = raw.indexOf('-')
    return (if(dash > 0) { raw.slice(0, dash) } else { raw })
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