// BCBIKEPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.bike.BCBIKEPublicKey
// 模块: bouncycastle::pqc::jcajce::provider::bike

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use bouncycastle::pqc::crypto::util::SubjectPublicKeyInfoFactory
use bouncycastle::pqc::jcajce::interfaces::BIKEKey
use bouncycastle::pqc::jcajce::spec::BIKEParameterSpec
use bouncycastle::pqc::legacy::bike::BIKEPublicKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::io
use std::security

interface BCBIKEPublicKey {

    public func init(keyInfo: SubjectPublicKeyInfo) {
    this.params = (BIKEPublicKeyParameters) PublicKeyFactory.createKey(keyInfo)
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (o instanceof BCBIKEPublicKey)        {
            BCBIKEPublicKey otherKey = (BCBIKEPublicKey)o;

            return Arrays.areEqual(params.getEncoded(), otherKey.params.getEncoded()) {
    }
    return false
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(params.getEncoded())
    }

    public func getAlgorithm(): String {
    return Strings.toUpperCase(params.getParameters().getName())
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

    public func getParameterSpec(): BIKEParameterSpec {
    return BIKEParameterSpec.fromName(params.getParameters().getName())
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